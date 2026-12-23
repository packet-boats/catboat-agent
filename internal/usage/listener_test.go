// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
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

// The names of previous keys given before shared listeners stay the same,
// so an Agent upgrade does not replace their engine users; listener
// credentials make a new name.
func TestPreviousNameWithListeners(t *testing.T) {
	p := &agentv1.PreviousKey{UserPsk: "k1", InboundCredentials: map[string]string{"in-2": "u1"}}
	h := sha256.New()
	h.Write([]byte("k1\x00in-2\x00u1"))
	if want := "dev~" + hex.EncodeToString(h.Sum(nil)[:6]); PreviousName("dev", p) != want {
		t.Fatalf("name %s, before shared listeners %s", PreviousName("dev", p), want)
	}
	a := &agentv1.PreviousKey{UserPsk: "k1", InboundCredentials: map[string]string{"in-2": "u1"}, ListenerUsers: []*agentv1.ListenerUser{
		{ListenerTag: "listener-1", RouteInstanceId: "r1", Credential: "c1"},
		{ListenerTag: "listener-1", RouteInstanceId: "r2", Credential: "c2"}}}
	b := &agentv1.PreviousKey{UserPsk: "k1", InboundCredentials: map[string]string{"in-2": "u1"}, ListenerUsers: []*agentv1.ListenerUser{
		{ListenerTag: "listener-1", RouteInstanceId: "r2", Credential: "c2"},
		{ListenerTag: "listener-1", RouteInstanceId: "r1", Credential: "c1"}}}
	c := &agentv1.PreviousKey{UserPsk: "k1", InboundCredentials: map[string]string{"in-2": "u1"}, ListenerUsers: []*agentv1.ListenerUser{
		{ListenerTag: "listener-1", RouteInstanceId: "r1", Credential: "c3"}}}
	if PreviousName("dev", a) != PreviousName("dev", b) {
		t.Fatal("the name depends on the order of listener users")
	}
	if PreviousName("dev", a) == PreviousName("dev", p) || PreviousName("dev", a) == PreviousName("dev", c) {
		t.Fatal("other listener credentials give the same name")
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
	pn := PreviousName("dev", prev)
	s.SetUsers([]*agentv1.ManagedInbound{{InboundTag: "listener-1", Ingress: true, ListenerRoutes: listener.Routes,
		Users: []*agentv1.ManagedUser{{Name: "dev", Previous: prev}, {Name: "other"}}}})
	all := map[string]string{"dev@r1": "n1", pn + "@r1": "o1", pn + "@r2": "o2", "other@r2": "x"}
	if got := names(s.Effective(listener, all)); !slices.Equal(got, []string{"dev@r1", pn + "@r1", "other@r2"}) {
		t.Fatalf("effective users %v", got)
	}

	s.mu.Lock()
	s.recordIngress(listener, singbox.SSMUser{Username: "dev@r1", UplinkBytes: 1000, DownlinkBytes: 2000}, 1000, 7, time.Now(), false)
	s.recordIngress(listener, singbox.SSMUser{Username: "dev@r2", UplinkBytes: 1000, DownlinkBytes: 2000}, 1000, 7, time.Now(), false)
	s.recordIngress(listener, singbox.SSMUser{Username: pn + "@r2", UplinkBytes: 10, DownlinkBytes: 20}, 1000, 7, time.Now(), false)
	q := slices.Clone(s.st.Queue[len(s.st.Queue)-3:])
	s.mu.Unlock()
	want := []struct {
		meter, route string
		cUp, cDown   int64
	}{{"si/r1/dev", "r1", 1000, 2000}, {"si/r2/dev", "r2", 500, 1000}, {"si/r2/" + pn, "r2", 5, 10}}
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
	open("c", "ingress-r1", pn+"@r1")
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
