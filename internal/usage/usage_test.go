// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/auditlog"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
	"github.com/packet-boats/catboat-agent/internal/sources"
)

type fakeEngine struct {
	resyncs int
	fails   int // how many of the next resyncs fail
	view    singbox.View
}

func (f *fakeEngine) WithSSM(fn func(v singbox.View) error) error { return fn(f.view) }
func (f *fakeEngine) Resync(context.Context) error {
	f.resyncs++
	if f.fails > 0 {
		f.fails--
		return errors.New("in-1: ssm GET /users: 500")
	}
	return nil
}

func newService(t *testing.T) (*Service, *fakeEngine) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &Service{StateDir: dir, Log: log, Audit: &auditlog.Log{Dir: dir, Log: log}}
	e := &fakeEngine{}
	if err := s.Open(e); err != nil {
		t.Fatal(err)
	}
	return s, e
}

// allowed is who may connect now.
func allowed(s *Service, in singbox.ManagedInbound, users map[string]string) map[string]string {
	a, _ := s.Effective(in, users)
	return a
}

var ingress = singbox.ManagedInbound{InboundTag: "in-1", RouteInstanceID: "r1", Ingress: true}

func TestGenerations(t *testing.T) {
	s, _ := newService(t)
	at := time.Now()
	read := func(up, down int64) {
		s.mu.Lock()
		s.recordIngress(ingress, singbox.SSMUser{Username: "dev", UplinkBytes: up, DownlinkBytes: down}, 1000, 7, at, false)
		s.mu.Unlock()
	}
	s.BeforeAdd(ingress, "dev")
	read(10, 20)
	read(10, 20) // unchanged: no snapshot
	read(15, 25)
	if n := len(s.st.Queue); n != 2 {
		t.Fatalf("queue: %d", n)
	}
	first := s.st.Queue[0].Instance
	// Re-added: counters start again in a new generation.
	s.BeforeAdd(ingress, "dev")
	read(3, 4)
	q := s.st.Queue[2]
	if q.Instance == first || q.Seq != 1 || q.Up != 3 {
		t.Fatalf("after re-add: %+v (first %s)", q, first)
	}
	// Counters that go back without an add also start a generation.
	read(1, 1)
	if q := s.st.Queue[3]; q.Instance == s.st.Queue[2].Instance || q.Seq != 1 {
		t.Fatalf("after a regression: %+v", q)
	}
	// Persisted: a restarted Agent continues the same source and sequence.
	s.mu.Lock()
	s.save()
	s.mu.Unlock()
	s2 := &Service{StateDir: s.StateDir, Log: s.Log, Audit: s.Audit}
	if err := s2.Open(&fakeEngine{}); err != nil {
		t.Fatal(err)
	}
	s2.mu.Lock()
	s2.recordIngress(ingress, singbox.SSMUser{Username: "dev", UplinkBytes: 2, DownlinkBytes: 2}, 1000, 7, at, false)
	s2.mu.Unlock()
	last := s2.st.Queue[len(s2.st.Queue)-1]
	if last.Instance != s.st.Queue[3].Instance || last.Seq != 2 {
		t.Fatalf("after restart: %+v", last)
	}
}

func TestCompactionKeepsBoundaries(t *testing.T) {
	s, _ := newService(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	at := time.Now()
	for i := int64(1); i <= maxQueue+10; i++ {
		s.recordIngress(ingress, singbox.SSMUser{Username: "dev", UplinkBytes: i, DownlinkBytes: i}, 1000, 1, at, i == 7)
	}
	if len(s.st.Queue) > maxQueue {
		t.Fatalf("not compacted: %d", len(s.st.Queue))
	}
	var boundary, last bool
	for _, q := range s.st.Queue {
		boundary = boundary || (q.Boundary && q.Up == 7)
		last = last || q.Up == maxQueue+10
	}
	if !boundary || !last {
		t.Fatalf("boundary kept %v, last kept %v", boundary, last)
	}
}

func budget(id, cred, period string, ceiling, base int64, from, until time.Time) *agentv1.QuotaBudget {
	return &agentv1.QuotaBudget{BudgetId: id, CredentialId: cred, Period: period, Bytes: ceiling, UsedBytes: base,
		ValidFrom: timestamppb.New(from), ValidUntil: timestamppb.New(until)}
}

func TestBudgets(t *testing.T) {
	s, e := newService(t)
	ctx := context.Background()
	now := time.Now()
	b := budget("b1", "dev", "2026-10", 1000, 400, now.Add(-time.Hour), now.Add(time.Hour))
	b.NextPeriod = budget("b2", "dev", "2026-11", 5000, 0, now.Add(30*time.Minute), now.Add(time.Hour))
	st := s.ApplyBudgets(ctx, &agentv1.QuotaBudgetUpdate{IssuedRevision: 3, Budgets: []*agentv1.QuotaBudget{
		b, budget("b3", "other", "2026-10", 100, 0, now.Add(-time.Hour), now.Add(-time.Minute)),
	}})
	if st.IssuedRevision != 3 || len(st.Budgets) != 2 {
		t.Fatalf("status: %v", st)
	}
	users := map[string]string{"dev": "k1", "other": "k2", "free": "k3"}
	eff := allowed(s, ingress, users)
	if _, ok := eff["other"]; ok {
		t.Fatal("a device whose slice expired is still served")
	}
	if _, ok := eff["dev"]; !ok || eff["free"] == "" {
		t.Fatalf("effective: %v", eff)
	}
	if !s.st.Audited["budget_expired/b3"] {
		t.Fatal("quota.budget.expired not audited")
	}
	// The server's base counts: 400 used, 600 left; 600 more blocks.
	s.eventBytes("dev", "r1", 599, now, now)
	s.enforce(ctx)
	if _, ok := allowed(s, ingress, users)["dev"]; !ok {
		t.Fatal("blocked too early")
	}
	s.eventBytes("dev", "r1", 1, now, now)
	s.enforce(ctx)
	if _, ok := allowed(s, ingress, users)["dev"]; ok {
		t.Fatal("not blocked at the ceiling")
	}
	if e.resyncs == 0 {
		t.Fatal("engine not resynced")
	}
	// The next period's slice applies from its start.
	s.mu.Lock()
	sl, _ := s.current("dev", now.Add(45*time.Minute))
	s.mu.Unlock()
	if sl.ID != "b2" {
		t.Fatalf("slice after the period edge: %s", sl.ID)
	}
	// Expiry is enforced locally too.
	past := timestamppb.New(now.Add(-time.Second))
	s.SetUsers([]*agentv1.ManagedInbound{{Users: []*agentv1.ManagedUser{{Name: "free", ExpiresAt: past}}}})
	if _, ok := allowed(s, ingress, users)["free"]; ok {
		t.Fatal("an expired device is still served")
	}
}

// A new slice's base can include bytes the Agent reported from connection
// events before its SSM reading; they must not count twice.
func TestBaseCountsPendingOnce(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	now := time.Now()
	s.ApplyBudgets(ctx, &agentv1.QuotaBudgetUpdate{IssuedRevision: 1, Budgets: []*agentv1.QuotaBudget{
		budget("b1", "dev", "2026-10", 1000, 0, now.Add(-time.Hour), now.Add(time.Hour))}})
	s.eventBytes("dev", "r1", 300, now, now)
	st := s.Status()
	if got := st.Budgets[0].UsedBytes; got != 300 {
		t.Fatalf("reported %d, want 300", got)
	}
	// The control plane re-cuts with the reported count as the base.
	st = s.ApplyBudgets(ctx, &agentv1.QuotaBudgetUpdate{IssuedRevision: 2, Budgets: []*agentv1.QuotaBudget{
		budget("b2", "dev", "2026-10", 800, 300, now.Add(-time.Hour), now.Add(time.Hour))}})
	if got := st.Budgets[0].UsedBytes; got != 300 {
		t.Fatalf("after the new base: %d, want 300", got)
	}
	// A base above what the Agent knows still raises its count.
	st = s.ApplyBudgets(ctx, &agentv1.QuotaBudgetUpdate{IssuedRevision: 3, Budgets: []*agentv1.QuotaBudget{
		budget("b3", "dev", "2026-10", 900, 500, now.Add(-time.Hour), now.Add(time.Hour))}})
	if got := st.Budgets[0].UsedBytes; got != 500 {
		t.Fatalf("after a higher base: %d, want 500", got)
	}
}

// A slice that runs low is re-cut before it runs out: the Agent asks again
// every second while the device keeps using it, not once per 15 seconds, and
// a device that barely moves does not ask every second.
// When the engine doesn't take the local policy, it is applied again until
// it does: a device that expired doesn't go on until something else changes.
func TestPolicyAppliedAgain(t *testing.T) {
	defer func(d time.Duration) { policyRetry = d }(policyRetry)
	policyRetry = 50 * time.Millisecond
	s, e := newService(t)
	s.SetUsers([]*agentv1.ManagedInbound{{InboundTag: "in-1", RouteInstanceId: "r1", Ingress: true,
		Users: []*agentv1.ManagedUser{{Name: "dev", UserPsk: "k", ExpiresAt: timestamppb.New(time.Now().Add(20 * time.Millisecond))}}}})
	e.fails = 2
	time.Sleep(30 * time.Millisecond)
	ctx := context.Background()
	s.enforce(ctx)
	s.enforce(ctx) // too soon
	if s.blocked["dev"] != "expired" || e.resyncs != 1 {
		t.Fatalf("blocked %v, applied %d times, want once", s.blocked, e.resyncs)
	}
	for range 3 {
		time.Sleep(60 * time.Millisecond)
		s.enforce(ctx)
	}
	if e.resyncs != 3 {
		t.Errorf("applied %d times, want two that fail and one", e.resyncs)
	}
}

func TestLowAskPacing(t *testing.T) {
	s, _ := newService(t)
	t0 := time.Now()
	const MiB = 1 << 20
	steps := []struct {
		after time.Duration
		used  int64
		want  bool
	}{
		{0, 10 * MiB, true},
		{500 * time.Millisecond, 11 * MiB, false},          // within a second
		{time.Second, 10*MiB + 512<<10, true},              // a second later, in use
		{3 * time.Second, 10*MiB + 512<<10 + 1000, false},  // idle
		{4 * time.Second, 10*MiB + 512<<10 + 64<<10, true}, // 64 KiB more
		{5 * time.Second, 1 * MiB, true},                   // a new period starts the count again
	}
	for i, st := range steps {
		if got := s.askLow("dev", st.used, t0.Add(st.after)); got != st.want {
			t.Fatalf("step %d: ask %v, want %v", i, got, st.want)
		}
	}
}

// A connection that closes between two updates counts toward the budget at
// once, from the totals on its closing event, not with the next SSM reading.
func TestClosedConnectionCounted(t *testing.T) {
	s, _ := newService(t)
	now := time.Now()
	s.ApplyBudgets(context.Background(), &agentv1.QuotaBudgetUpdate{IssuedRevision: 1, Budgets: []*agentv1.QuotaBudget{
		budget("b1", "dev", "2026-10", 1<<20, 0, now.Add(-time.Hour), now.Add(time.Hour))}})
	tr := s.trk
	tr.conns, tr.routes, tr.ingress = map[string]*conn{}, map[string]string{"in-1": "r1"}, map[string]bool{"in-1": true}
	info := func(id string, up, down int64) *singbox.ConnInfo {
		return &singbox.ConnInfo{ID: id, Inbound: "in-1", User: "dev", Source: "127.0.0.1:5000", UplinkTotal: up, DownlinkTotal: down}
	}
	pending := func() int64 { s.mu.Lock(); defer s.mu.Unlock(); return s.pending["dev"] }
	tr.event(singbox.ConnEvent{Type: 0, ID: "c1", Conn: info("c1", 0, 0)})
	tr.event(singbox.ConnEvent{Type: 1, ID: "c1", UpDelta: 100})
	tr.event(singbox.ConnEvent{Type: 2, ID: "c1", Conn: info("c1", 100, 600)})
	if got := pending(); got != 700 {
		t.Fatalf("after a close: %d, want 700", got)
	}
	// A connection listed after a reset already has bytes that were counted
	// before; only what it moves after the listing counts.
	tr.event(singbox.ConnEvent{Type: 0, ID: "c2", Conn: info("c2", 200, 300)})
	tr.event(singbox.ConnEvent{Type: 2, ID: "c2", Conn: info("c2", 200, 600)})
	if got := pending(); got != 1000 {
		t.Fatalf("after a listed connection closed: %d, want 1000", got)
	}
}

// An update whose second began before an SSM reading counts only the part
// after the reading; the reading already holds the rest.
func TestUpdateAfterReading(t *testing.T) {
	s, _ := newService(t)
	now := time.Now()
	s.ApplyBudgets(context.Background(), &agentv1.QuotaBudgetUpdate{IssuedRevision: 1, Budgets: []*agentv1.QuotaBudget{
		budget("b1", "dev", "2026-10", 1<<30, 0, now.Add(-time.Hour), now.Add(time.Hour))}})
	pending := func() int64 { s.mu.Lock(); defer s.mu.Unlock(); return s.pending["dev"] }
	s.mu.Lock()
	s.readAt["dev"] = now.Add(-250 * time.Millisecond)
	s.mu.Unlock()
	s.eventBytes("dev", "r1", 4000, now.Add(-time.Second), now)
	if got := pending(); got != 1000 {
		t.Fatalf("an update across the reading: %d, want 1000", got)
	}
	s.eventBytes("dev", "r1", 4000, now.Add(-2*time.Second), now.Add(-time.Second))
	if got := pending(); got != 1000 {
		t.Fatalf("an update before the reading: %d, want 1000", got)
	}
	s.eventBytes("dev", "r1", 500, now, now.Add(time.Second))
	if got := pending(); got != 1500 {
		t.Fatalf("an update after the reading: %d, want 1500", got)
	}
	// Through the tracker: the connection's last update was a second ago.
	tr := s.trk
	tr.conns, tr.routes, tr.ingress = map[string]*conn{}, map[string]string{"in-1": "r1"}, map[string]bool{"in-1": true}
	tr.event(singbox.ConnEvent{Type: 0, ID: "c1", Conn: &singbox.ConnInfo{ID: "c1", Inbound: "in-1", User: "dev", Source: "127.0.0.1:5000"}})
	tr.conns["c1"].at = time.Now().Add(-time.Second)
	s.mu.Lock()
	s.readAt["dev"], s.pending["dev"] = time.Now().Add(-500*time.Millisecond), 0
	s.mu.Unlock()
	tr.event(singbox.ConnEvent{Type: 1, ID: "c1", DownDelta: 10000})
	if got := pending(); got < 4900 || got > 5100 {
		t.Fatalf("a tracked update across the reading: %d, want about 5000", got)
	}
}

func TestSourceKey(t *testing.T) {
	for _, c := range []struct {
		in     string
		prefix uint32
		want   string
	}{
		{"203.0.113.7:5000", 0, "203.0.113.7"},
		{"[2001:db8:1:2:aa::1]:443", 0, "2001:db8:1:2::/64"},
		{"[2001:db8:1:2:bb::9]:443", 0, "2001:db8:1:2::/64"},
		{"[2001:db8:1:2:bb::9]:443", 56, "2001:db8:1::/56"},
		{"[2001:db8:1:2ff:bb::9]:443", 56, "2001:db8:1:200::/56"},
		{"[2001:db8:1:2:bb::9]:443", 128, "2001:db8:1:2:bb::9/128"},
		{"[2001:db8:1:2:bb::9]:443", 200, "2001:db8:1:2::/64"},
		{"[::ffff:198.51.100.1]:80", 56, "198.51.100.1"},
		{"198.51.100.2", 0, "198.51.100.2"},
		{"not an address", 0, "not an address"},
	} {
		cn := &conn{info: singbox.ConnInfo{Source: c.in}, addr: sourceAddr(c.in)}
		if got := sourceKey(cn, c.prefix); got != c.want {
			t.Errorf("%s /%d: %s, want %s", c.in, c.prefix, got, c.want)
		}
	}
}

// Device connections on an entry count towards the device's sources;
// connections on other inbounds, and connections listed again after the
// stream restarted, are not opened again.
func TestDeviceSources(t *testing.T) {
	s, _ := newService(t)
	s.Sources = &sources.Log{Dir: s.StateDir, Log: s.Log}
	tr := s.trk
	tr.conns, tr.routes = map[string]*conn{}, map[string]string{"in-1": "r1", "link-1": "r1"}
	tr.ingress = map[string]bool{"in-1": true, "link-1": false}
	tr.subscribed = time.Now().Add(-time.Minute)
	info := func(id, inbound, user, src string, created time.Time, down int64) *singbox.ConnInfo {
		return &singbox.ConnInfo{ID: id, Inbound: inbound, User: user, Source: src, CreatedAt: created.UnixMilli(), DownlinkTotal: down}
	}
	now := time.Now()
	tr.event(singbox.ConnEvent{Type: 0, ID: "c1", Conn: info("c1", "in-1", "dev", "[::ffff:198.51.100.1]:5000", now, 0)})
	tr.event(singbox.ConnEvent{Type: 1, ID: "c1", DownDelta: 100})
	tr.event(singbox.ConnEvent{Type: 2, ID: "c1", Conn: info("c1", "in-1", "dev", "[::ffff:198.51.100.1]:5000", now, 600)})
	// Listed again after a restart of the stream: open before it.
	tr.event(singbox.ConnEvent{Type: 0, ID: "c2", Conn: info("c2", "in-1", "dev", "203.0.113.9:7000", now.Add(-time.Hour), 5000)})
	tr.event(singbox.ConnEvent{Type: 1, ID: "c2", UpDelta: 40})
	// A link between Hosts, and a connection with no device.
	tr.event(singbox.ConnEvent{Type: 0, ID: "c3", Conn: info("c3", "link-1", "dev", "192.0.2.1:9000", now, 0)})
	tr.event(singbox.ConnEvent{Type: 1, ID: "c3", DownDelta: 70})
	tr.event(singbox.ConnEvent{Type: 0, ID: "c4", Conn: info("c4", "in-1", "", "192.0.2.2:9000", now, 0)})
	tr.event(singbox.ConnEvent{Type: 1, ID: "c4", DownDelta: 70})
	s.Sources.Tick(time.Now())
	type total struct {
		conns uint32
		bytes int64
	}
	got := map[string]total{}
	for _, r := range s.Sources.Pending(10) {
		if r.Credential != "dev" || r.Minutes == 0 {
			t.Fatalf("record %+v", r)
		}
		g := got[r.Source]
		got[r.Source] = total{g.conns + r.Connections, g.bytes + r.Bytes}
	}
	want := map[string]total{"198.51.100.1": {1, 600}, "203.0.113.9": {0, 40}}
	if len(got) != len(want) || got["198.51.100.1"] != want["198.51.100.1"] || got["203.0.113.9"] != want["203.0.113.9"] {
		t.Fatalf("sources %v, want %v", got, want)
	}
}
