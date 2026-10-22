// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/auditlog"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
)

type fakeEngine struct{ resyncs int }

func (f *fakeEngine) WithSSM(fn func(v singbox.View) error) error { return fn(singbox.View{}) }
func (f *fakeEngine) Resync(context.Context) error                { f.resyncs++; return nil }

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
	eff := s.Effective(ingress, users)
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
	s.eventBytes("dev", "r1", 599)
	s.enforce(ctx)
	if _, ok := s.Effective(ingress, users)["dev"]; !ok {
		t.Fatal("blocked too early")
	}
	s.eventBytes("dev", "r1", 1)
	s.enforce(ctx)
	if _, ok := s.Effective(ingress, users)["dev"]; ok {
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
	if _, ok := s.Effective(ingress, users)["free"]; ok {
		t.Fatal("an expired device is still served")
	}
}

func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7:5000":         "203.0.113.7",
		"[2001:db8:1:2:aa::1]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:2:bb::9]:443": "2001:db8:1:2::/64",
		"[::ffff:198.51.100.1]:80": "198.51.100.1",
		"198.51.100.2":             "198.51.100.2",
	} {
		if got := sourceKey(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
