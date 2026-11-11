// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
	"github.com/packet-boats/catboat-agent/internal/sources"
)

func TestPreviousName(t *testing.T) {
	a := &agentv1.PreviousKey{UserPsk: "k1", InboundCredentials: map[string]string{"in-2": "u1", "in-3": "u2"}}
	b := &agentv1.PreviousKey{UserPsk: "k1", InboundCredentials: map[string]string{"in-3": "u2", "in-2": "u1"}}
	c := &agentv1.PreviousKey{UserPsk: "k2", InboundCredentials: map[string]string{"in-2": "u1", "in-3": "u2"}}
	if PreviousName("dev", a) != PreviousName("dev", b) {
		t.Fatal("the name depends on map order")
	}
	if PreviousName("dev", a) == PreviousName("dev", c) {
		t.Fatal("another key has the same name")
	}
	if n := PreviousName("dev", a); !strings.HasPrefix(n, "dev~") || device(n) != "dev" || device("dev") != "dev" {
		t.Fatalf("name %q", n)
	}
}

func usersWith(prev *agentv1.PreviousKey) []*agentv1.ManagedInbound {
	return []*agentv1.ManagedInbound{{InboundTag: "in-1", RouteInstanceId: "r1", Ingress: true, Users: []*agentv1.ManagedUser{
		{Name: "dev", UserPsk: "new", MaxIps: 1, Previous: prev},
		{Name: "other", UserPsk: "x"},
	}}}
}

func names(m map[string]string) []string {
	var out []string
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// A device's previous key is a second engine user while its grace lasts,
// and everything it carries counts as the device.
func TestPreviousKey(t *testing.T) {
	s, e := newService(t)
	s.Sources = &sources.Log{Dir: s.StateDir, Log: s.Log}
	closed := make(chan string, 16)
	e.view = singbox.View{Release: &singbox.Release{ManagedInbounds: []singbox.ManagedInbound{ingress}}, HasAPI: true,
		API: singbox.API{Port: fakeAPI(t, closed), Secret: "s"}}
	tr := s.trk
	tr.restart(singbox.View{})
	tr.conns, tr.routes, tr.ingress = map[string]*conn{}, map[string]string{"in-1": "r1"}, map[string]bool{"in-1": true}
	tr.api = e.view.API
	tr.subscribed = time.Now().Add(-time.Minute)
	ctx := context.Background()

	// A connection opened with the old key before the rotation.
	start := time.Now()
	info := func(id, user, src string, created time.Time) *singbox.ConnInfo {
		return &singbox.ConnInfo{ID: id, Inbound: "in-1", User: user, Source: src, CreatedAt: created.UnixMilli()}
	}
	tr.event(singbox.ConnEvent{Type: 0, ID: "before", Conn: info("before", "dev", "198.51.100.1:5000", start.Add(-time.Hour))})

	prev := &agentv1.PreviousKey{UserPsk: "old", Until: timestamppb.New(time.Now().Add(time.Hour))}
	pn := PreviousName("dev", prev)
	s.SetUsers(usersWith(prev))
	all := map[string]string{"dev": "new", pn: "old", "other": "x"}
	if got := names(s.Effective(ingress, all)); !slices.Equal(got, []string{"dev", pn, "other"}) {
		t.Fatalf("effective users %v", got)
	}
	// Without the device's own key, the previous one doesn't work either.
	if got := names(s.Effective(ingress, map[string]string{pn: "old", "other": "x"})); !slices.Equal(got, []string{"other"}) {
		t.Fatalf("effective users without the device %v", got)
	}
	// A stale previous key the Agent wasn't given doesn't work.
	stale := PreviousName("dev", &agentv1.PreviousKey{UserPsk: "older"})
	if got := names(s.Effective(ingress, map[string]string{"dev": "new", stale: "older"})); !slices.Equal(got, []string{"dev"}) {
		t.Fatalf("effective users with a stale key %v", got)
	}

	// Usage of the previous key is the device's, on a meter of its own.
	s.BeforeAdd(ingress, pn)
	s.mu.Lock()
	s.recordIngress(ingress, singbox.SSMUser{Username: pn, UplinkBytes: 10, DownlinkBytes: 20}, 1000, 7, time.Now(), false)
	q := s.st.Queue[len(s.st.Queue)-1]
	s.mu.Unlock()
	if q.Credential != "dev" || q.MeterID != "si/r1/"+pn {
		t.Fatalf("snapshot %+v", q)
	}

	// Connections with either key are the device's: device sources, and
	// max_ips counts them together.
	tr.event(singbox.ConnEvent{Type: 0, ID: "old", Conn: info("old", pn, "198.51.100.1:5001", time.Now())})
	tr.event(singbox.ConnEvent{Type: 1, ID: "old", DownDelta: 500})
	tr.event(singbox.ConnEvent{Type: 0, ID: "new", Conn: info("new", "dev", "198.51.100.1:5002", time.Now())})
	tr.event(singbox.ConnEvent{Type: 0, ID: "far", Conn: info("far", pn, "203.0.113.7:6000", time.Now())})
	select {
	case id := <-closed:
		if id != "far" {
			t.Fatalf("closed %s over max_ips", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a second source over the two keys was not closed")
	}
	tr.event(singbox.ConnEvent{Type: 2, ID: "far", Conn: info("far", pn, "203.0.113.7:6000", time.Now())})
	s.Sources.Tick(time.Now())
	for _, r := range s.Sources.Pending(10) {
		if r.Credential != "dev" {
			t.Fatalf("device source %+v", r)
		}
	}

	// The control plane shortens the grace (the device pulled its new
	// configuration): it ends at once. The previous key stops working and
	// the connection opened before the rotation is closed; the ones opened
	// since stay, since closing the previous key's user is the engine's
	// job when it leaves.
	ended := &agentv1.PreviousKey{UserPsk: "old", Until: timestamppb.New(time.Now().Add(-time.Second))}
	s.SetUsers(usersWith(ended))
	if got := names(s.Effective(ingress, all)); !slices.Equal(got, []string{"dev", "other"}) {
		t.Fatalf("effective users after the grace %v", got)
	}
	s.enforce(ctx)
	got := []string{<-closed}
	select {
	case id := <-closed:
		got = append(got, id)
	case <-time.After(300 * time.Millisecond):
	}
	if !slices.Equal(got, []string{"before"}) {
		t.Fatalf("closed %v after the grace", got)
	}
	if len(s.st.Ending) != 0 {
		t.Fatalf("still ending: %v", s.st.Ending)
	}
	// Once ended, a resend of the same key doesn't revive it.
	s.SetUsers(usersWith(prev))
	if got := names(s.Effective(ingress, all)); !slices.Equal(got, []string{"dev", "other"}) {
		t.Fatalf("effective users after a resend %v", got)
	}
}

// A grace ends by the Agent's own clock, also after a restart, and a user
// set without the previous key ends it at once.
func TestPreviousKeyEnds(t *testing.T) {
	s, e := newService(t)
	ctx := context.Background()
	prev := &agentv1.PreviousKey{UserPsk: "old", Until: timestamppb.New(time.Now().Add(time.Hour))}
	pn := PreviousName("dev", prev)
	all := map[string]string{"dev": "new", pn: "old"}
	s.SetUsers(usersWith(prev))
	s.enforce(ctx)
	if e.resyncs != 0 {
		t.Fatalf("resynced %d times during the grace", e.resyncs)
	}
	// Restarted: the grace is persisted.
	s2 := &Service{StateDir: s.StateDir, Log: s.Log, Audit: s.Audit}
	e2 := &fakeEngine{}
	if err := s2.Open(e2); err != nil {
		t.Fatal(err)
	}
	if got := names(s2.Effective(ingress, all)); !slices.Equal(got, []string{"dev", pn}) {
		t.Fatalf("effective users after a restart %v", got)
	}
	// The grace runs out.
	s2.mu.Lock()
	s2.st.Users["dev"].Previous.Until = time.Now().Add(-time.Millisecond)
	s2.mu.Unlock()
	s2.enforce(ctx)
	if e2.resyncs != 1 {
		t.Fatalf("resynced %d times when the grace ran out", e2.resyncs)
	}
	if got := names(s2.Effective(ingress, all)); !slices.Equal(got, []string{"dev"}) {
		t.Fatalf("effective users after the grace %v", got)
	}
	s2.enforce(ctx)
	if e2.resyncs != 1 {
		t.Fatalf("resynced again: %d", e2.resyncs)
	}

	// A new rotation is a new user; a user set without it ends it.
	next := &agentv1.PreviousKey{UserPsk: "new", Until: timestamppb.New(time.Now().Add(time.Hour))}
	nn := PreviousName("dev", next)
	s2.SetUsers(usersWith(next))
	if got := names(s2.Effective(ingress, map[string]string{"dev": "newer", nn: "new"})); !slices.Equal(got, []string{"dev", nn}) {
		t.Fatalf("effective users after a second rotation %v", got)
	}
	s2.SetUsers(usersWith(nil))
	if got := names(s2.Effective(ingress, map[string]string{"dev": "newer", nn: "new"})); !slices.Equal(got, []string{"dev"}) {
		t.Fatalf("effective users without the previous key %v", got)
	}
	if len(s2.st.Ending) != 1 || s2.st.Ending[0].Credential != "dev" {
		t.Fatalf("ending %v", s2.st.Ending)
	}
	// No engine: nothing to close, and the ending is done.
	s2.closeEnded(ctx)
	if len(s2.st.Ending) != 0 {
		t.Fatalf("still ending: %v", s2.st.Ending)
	}

	// A device blocked here loses both keys.
	s2.SetUsers(usersWith(next))
	s2.mu.Lock()
	s2.blocked = map[string]string{"dev": "quota_exhausted"}
	s2.mu.Unlock()
	if got := names(s2.Effective(ingress, map[string]string{"dev": "newer", nn: "new", "other": "x"})); !slices.Equal(got, []string{"other"}) {
		t.Fatalf("effective users of a blocked device %v", got)
	}
}
