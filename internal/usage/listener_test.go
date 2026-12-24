// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
)

var listener = singbox.ManagedInbound{InboundTag: "listener-1", SSMPath: "/listener-1", Ingress: true,
	Routes: map[string]string{"r1": "ingress-r1", "r2": "ingress-r2"}}

func TestListenerNames(t *testing.T) {
	for _, c := range []struct{ user, device, key string }{
		{"dev", "dev", "dev"},
		{"dev~0a1b2c", "dev", "dev~0a1b2c"},
		{"dev@r1", "dev", "dev"},
		{"dev~0a1b2c@r1", "dev", "dev~0a1b2c"},
	} {
		if device(c.user) != c.device || keyUser(c.user) != c.key {
			t.Errorf("%s: device %q key %q", c.user, device(c.user), keyUser(c.user))
		}
	}
	if r := listener.Route("dev~0a1b2c@r2"); r != "r2" {
		t.Errorf("route %q", r)
	}
	if r := ingress.Route("dev"); r != "r1" {
		t.Errorf("route on a listener of its own %q", r)
	}
}

// The name of a previous key on inbounds other than shared listeners does
// not depend on listener credentials, so an Agent upgrade or a route that
// leaves its import does not replace its engine user. On a shared listener
// each route's old credential has a name of its own.
func TestPreviousNameWithListeners(t *testing.T) {
	p := &agentv1.PreviousKey{UserPsk: "k1", InboundCredentials: map[string]string{"in-2": "u1"}}
	h := sha256.New()
	h.Write([]byte("k1\x00in-2\x00u1"))
	want := "dev~" + hex.EncodeToString(h.Sum(nil)[:6])
	if got := PreviousName("dev", p); got != want {
		t.Fatalf("name %s, before shared listeners %s", got, want)
	}
	p.ListenerUsers = []*agentv1.ListenerUser{{ListenerTag: "listener-1", RouteInstanceId: "r1", Credential: "c1"}}
	if got := PreviousName("dev", p); got != want {
		t.Fatalf("name %s with a listener credential, want %s", got, want)
	}
	name := func(tag, route, cred string) string {
		return PreviousListenerName("dev", &agentv1.ListenerUser{ListenerTag: tag, RouteInstanceId: route, Credential: cred})
	}
	n := name("listener-1", "r1", "c1")
	if !strings.HasPrefix(n, "dev~") || !strings.HasSuffix(n, "@r1") || device(n) != "dev" {
		t.Fatalf("listener name %s", n)
	}
	for _, o := range []string{name("listener-2", "r1", "c1"), name("listener-1", "r2", "c1"), name("listener-1", "r1", "c2")} {
		if o == n {
			t.Fatalf("another old credential has the name %s too", o)
		}
	}
}

// Every route keeps its old credential for its own grace: one that ends, or
// that a user set for its listener no longer gives, leaves the others alone,
// also on another listener of the Host.
func TestListenerGraces(t *testing.T) {
	s, e := newService(t)
	closed := make(chan string, 16)
	second := singbox.ManagedInbound{InboundTag: "listener-2", Ingress: true, Routes: map[string]string{"r3": "ingress-r3"}}
	e.view = singbox.View{Release: &singbox.Release{ManagedInbounds: []singbox.ManagedInbound{listener, second}}, HasAPI: true,
		API: singbox.API{Port: fakeAPI(t, closed), Secret: "s"}}
	tr := s.trk
	tr.restart(singbox.View{})
	routes, ing := inboundRoutes(e.view.Release)
	tr.conns, tr.routes, tr.ingress, tr.api = map[string]*conn{}, routes, ing, e.view.API
	tr.subscribed = time.Now().Add(-time.Minute)
	for _, r := range []string{"r1", "r2", "r3"} {
		tr.event(singbox.ConnEvent{Type: 0, ID: "old-" + r, Conn: &singbox.ConnInfo{ID: "old-" + r, Inbound: "ingress-" + r,
			User: "dev@" + r, Source: "198.51.100.1:5000", CreatedAt: time.Now().Add(-time.Hour).UnixMilli()}})
	}

	hour := timestamppb.New(time.Now().Add(time.Hour))
	old := func(tag, route string, until *timestamppb.Timestamp) *agentv1.ListenerUser {
		return &agentv1.ListenerUser{ListenerTag: tag, RouteInstanceId: route, Credential: "old-" + route, Until: until}
	}
	set := func(in singbox.ManagedInbound, prev *agentv1.PreviousKey) *agentv1.ManagedInbound {
		return &agentv1.ManagedInbound{InboundTag: in.InboundTag, Ingress: true, ListenerRoutes: in.Routes,
			Users: []*agentv1.ManagedUser{{Name: "dev", Previous: prev}}}
	}
	p1, p2, p3 := old("listener-1", "r1", nil), old("listener-1", "r2", hour), old("listener-2", "r3", hour)
	n1, n2, n3 := PreviousListenerName("dev", p1), PreviousListenerName("dev", p2), PreviousListenerName("dev", p3)
	check := func(when string, want1, want2 []string) {
		t.Helper()
		if got := names(s.Effective(listener, map[string]string{"dev@r1": "a", "dev@r2": "b", n1: "old-r1", n2: "old-r2"})); !slices.Equal(got, want1) {
			t.Fatalf("%s: listener-1 has %v, want %v", when, got, want1)
		}
		if got := names(s.Effective(second, map[string]string{"dev@r3": "c", n3: "old-r3"})); !slices.Equal(got, want2) {
			t.Fatalf("%s: listener-2 has %v, want %v", when, got, want2)
		}
	}
	sorted := func(v ...string) []string { slices.Sort(v); return v }

	// Each inbound's users may carry only that listener's old credentials.
	first := []*agentv1.ManagedInbound{
		set(listener, &agentv1.PreviousKey{Until: hour, ListenerUsers: []*agentv1.ListenerUser{p1, p2}}),
		set(second, &agentv1.PreviousKey{ListenerUsers: []*agentv1.ListenerUser{p3}})}
	s.SetUsers(first)
	s.SetUsers(first)
	check("rotated", sorted("dev@r1", "dev@r2", n1, n2), sorted("dev@r3", n3))
	if len(s.st.Ending) != 0 {
		t.Fatalf("ending %v", s.st.Ending)
	}

	// Restarted: every grace is persisted.
	s2 := &Service{StateDir: s.StateDir, Log: s.Log, Audit: s.Audit}
	if err := s2.Open(&fakeEngine{}); err != nil {
		t.Fatal(err)
	}
	if got := names(s2.Effective(second, map[string]string{"dev@r3": "c", n3: "old-r3"})); !slices.Equal(got, sorted("dev@r3", n3)) {
		t.Fatalf("after a restart %v", got)
	}

	// r1's grace ends: only its old connection closes.
	ctx := context.Background()
	gone := old("listener-1", "r1", timestamppb.New(time.Now().Add(-time.Second)))
	s.SetUsers([]*agentv1.ManagedInbound{set(listener, &agentv1.PreviousKey{Until: hour, ListenerUsers: []*agentv1.ListenerUser{gone, p2}})})
	check("r1 ended", sorted("dev@r1", "dev@r2", n2), sorted("dev@r3", n3))
	expect := func(want string) {
		t.Helper()
		s.enforce(ctx)
		select {
		case id := <-closed:
			if id != want {
				t.Fatalf("closed %s, want %s", id, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s was not closed", want)
		}
		select {
		case id := <-closed:
			t.Fatalf("also closed %s", id)
		case <-time.After(200 * time.Millisecond):
		}
	}
	expect("old-r1")
	tr.event(singbox.ConnEvent{Type: 2, ID: "old-r1", Conn: &singbox.ConnInfo{ID: "old-r1"}})

	// r3's runs out by the Agent's clock, while it is offline.
	s.mu.Lock()
	s.st.Users["dev"].Listeners["listener-2"]["r3"].Until = time.Now().Add(-time.Millisecond)
	s.mu.Unlock()
	expect("old-r3")
	tr.event(singbox.ConnEvent{Type: 2, ID: "old-r3", Conn: &singbox.ConnInfo{ID: "old-r3"}})
	check("r3 ran out", sorted("dev@r1", "dev@r2", n2), []string{"dev@r3"})

	// A user set for listener-1 without old credentials ends r2's.
	s.SetUsers([]*agentv1.ManagedInbound{set(listener, nil)})
	check("r2 dropped", sorted("dev@r1", "dev@r2"), []string{"dev@r3"})
	expect("old-r2")
}

// The second pass after a removal closes connections whose events arrive
// late, but not the ones a device opens once it was added again.
func TestRemovedThenAddedAgain(t *testing.T) {
	s, e := newService(t)
	closed := make(chan string, 16)
	e.view = singbox.View{Release: &singbox.Release{ManagedInbounds: []singbox.ManagedInbound{listener}}, HasAPI: true,
		API: singbox.API{Port: fakeAPI(t, closed), Secret: "s"}}
	tr := s.trk
	tr.restart(singbox.View{})
	routes, ing := inboundRoutes(e.view.Release)
	tr.conns, tr.routes, tr.ingress, tr.api = map[string]*conn{}, routes, ing, e.view.API
	tr.subscribed = time.Now().Add(-time.Minute)
	opened := time.Now()
	s.AfterRemove(context.Background(), e.view, listener, "dev@r1")
	event := func(id string, created time.Time) {
		tr.event(singbox.ConnEvent{Type: 0, ID: id, Conn: &singbox.ConnInfo{ID: id, Inbound: "ingress-r1", User: "dev@r1",
			Source: "198.51.100.1:5000", CreatedAt: created.UnixMilli()}})
	}
	time.Sleep(20 * time.Millisecond)
	event("late", opened)
	event("again", time.Now())
	select {
	case id := <-closed:
		if id != "late" {
			t.Fatalf("closed %s", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connection whose event came late stayed open")
	}
	select {
	case id := <-closed:
		t.Fatalf("also closed %s", id)
	case <-time.After(300 * time.Millisecond):
	}
}

// On a shared listener a device is one engine user per route: each meters
// to its route with that route's factor, previous keys work per route while
// the device has its new key on it, and removing one closes only that
// route's connections.
func TestListenerUsers(t *testing.T) {
	s, e := newService(t)
	closed := make(chan string, 16)
	e.view = singbox.View{Release: &singbox.Release{ManagedInbounds: []singbox.ManagedInbound{listener}}, HasAPI: true,
		API: singbox.API{Port: fakeAPI(t, closed), Secret: "s"}}
	s.SetPolicy(&agentv1.PolicySnapshot{ChargePolicyRev: 2, ChargeFactorMilli: map[string]uint32{"r2": 500}})

	prev := &agentv1.PreviousKey{UserPsk: "old", Until: timestamppb.New(time.Now().Add(time.Hour)),
		ListenerUsers: []*agentv1.ListenerUser{{ListenerTag: "listener-1", RouteInstanceId: "r1", Credential: "o1"},
			{ListenerTag: "listener-1", RouteInstanceId: "r2", Credential: "o2"}}}
	p1, p2 := PreviousListenerName("dev", prev.ListenerUsers[0]), PreviousListenerName("dev", prev.ListenerUsers[1])
	k2, _ := singbox.SplitUser(p2)
	s.SetUsers([]*agentv1.ManagedInbound{{InboundTag: "listener-1", Ingress: true, ListenerRoutes: listener.Routes,
		Users: []*agentv1.ManagedUser{{Name: "dev", Previous: prev}, {Name: "other"}}}})
	all := map[string]string{"dev@r1": "n1", p1: "o1", p2: "o2", "other@r2": "x"}
	if got := names(s.Effective(listener, all)); !slices.Equal(got, []string{"dev@r1", p1, "other@r2"}) {
		t.Fatalf("effective users %v", got)
	}

	s.mu.Lock()
	s.recordIngress(listener, singbox.SSMUser{Username: "dev@r1", UplinkBytes: 1000, DownlinkBytes: 2000}, 1000, 7, time.Now(), false)
	s.recordIngress(listener, singbox.SSMUser{Username: "dev@r2", UplinkBytes: 1000, DownlinkBytes: 2000}, 1000, 7, time.Now(), false)
	s.recordIngress(listener, singbox.SSMUser{Username: p2, UplinkBytes: 10, DownlinkBytes: 20}, 1000, 7, time.Now(), false)
	q := slices.Clone(s.st.Queue[len(s.st.Queue)-3:])
	s.mu.Unlock()
	want := []struct {
		meter, route string
		cUp, cDown   int64
	}{{"si/r1/dev", "r1", 1000, 2000}, {"si/r2/dev", "r2", 500, 1000}, {"si/r2/" + k2, "r2", 5, 10}}
	for i, w := range want {
		if q[i].MeterID != w.meter || q[i].Route != w.route || q[i].Credential != "dev" || q[i].CUp != w.cUp || q[i].CDown != w.cDown {
			t.Errorf("snapshot %d: %+v, want %+v", i, q[i], w)
		}
	}

	routes, ing := inboundRoutes(e.view.Release)
	if routes["ingress-r1"] != "r1" || routes["ingress-r2"] != "r2" || !ing["ingress-r2"] || routes["listener-1"] != "" {
		t.Fatalf("routes %v ingress %v", routes, ing)
	}
	tr := s.trk
	tr.restart(singbox.View{})
	tr.conns, tr.routes, tr.ingress, tr.api = map[string]*conn{}, routes, ing, e.view.API
	tr.subscribed = time.Now().Add(-time.Minute)
	open := func(id, inbound, user string) {
		tr.event(singbox.ConnEvent{Type: 0, ID: id, Conn: &singbox.ConnInfo{ID: id, Inbound: inbound, User: user,
			Source: "198.51.100.1:5000", CreatedAt: time.Now().UnixMilli()}})
	}
	open("a", "ingress-r1", "dev@r1")
	open("b", "ingress-r2", "dev@r2")
	open("c", "ingress-r1", p1)
	open("d", "listener-1", "") // a REALITY fallback, no user
	s.AfterRemove(context.Background(), e.view, listener, "dev@r1")
	if got := <-closed; got != "a" {
		t.Fatalf("closed %s", got)
	}
	select {
	case id := <-closed:
		t.Fatalf("also closed %s", id)
	case <-time.After(200 * time.Millisecond):
	}
	if n, _ := s.Close(context.Background(), []string{"dev"}, nil); n != 3 {
		t.Fatalf("closed %d of the device's connections on the listener", n)
	}
}
