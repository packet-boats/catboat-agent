// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"testing"
	"time"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
)

// max_ips counts a device's IPv6 sources by the prefix the control plane
// sends: privacy addresses in one prefix are one source, and a new prefix
// length applies to the connections already open.
func TestIPv6SourcePrefix(t *testing.T) {
	s, e := newService(t)
	closed := make(chan string, 16)
	e.view = singbox.View{Release: &singbox.Release{ManagedInbounds: []singbox.ManagedInbound{ingress}}, HasAPI: true,
		API: singbox.API{Port: fakeAPI(t, closed), Secret: "s"}}
	tr := s.trk
	tr.restart(singbox.View{})
	tr.conns, tr.routes, tr.ingress = map[string]*conn{}, map[string]string{"in-1": "r1"}, map[string]bool{"in-1": true}
	tr.api = e.view.API
	tr.subscribed = time.Now().Add(-time.Minute)
	users := func(prefix uint32) []*agentv1.ManagedInbound {
		return []*agentv1.ManagedInbound{{InboundTag: "in-1", RouteInstanceId: "r1", Ingress: true, Users: []*agentv1.ManagedUser{
			{Name: "dev", UserPsk: "k", MaxIps: 2, Ipv6SourcePrefix: prefix}}}}
	}
	s.SetUsers(users(0))
	n := 0
	open := func(src string) string {
		n++
		id := "c" + string(rune('a'+n))
		tr.event(singbox.ConnEvent{Type: 0, ID: id, Conn: &singbox.ConnInfo{ID: id, Inbound: "in-1", User: "dev", Source: src,
			CreatedAt: time.Now().Add(time.Duration(n) * time.Millisecond).UnixMilli()}})
		return id
	}
	none := func(what string) {
		t.Helper()
		select {
		case id := <-closed:
			t.Fatalf("%s: closed %s", what, id)
		case <-time.After(300 * time.Millisecond):
		}
	}
	// Five privacy addresses in one /64 are one source.
	for _, a := range []string{"2001:db8:1:1::a", "2001:db8:1:1::b", "2001:db8:1:1:5::c", "2001:db8:1:1:6::d", "2001:db8:1:1:7::e"} {
		open("[" + a + "]:40000")
	}
	none("one /64")
	// A second /64 is the second source; an IPv4 address then is a third,
	// and the newest is closed.
	open("[2001:db8:1:2::1]:40000")
	none("two sources")
	last := open("198.51.100.1:5000")
	select {
	case id := <-closed:
		if id != last {
			t.Fatalf("closed %s, want the newest %s", id, last)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a third source was not closed")
	}
	tr.event(singbox.ConnEvent{Type: 2, ID: last})

	// With /56 the two /64s are one source, at once: another IPv4 address
	// is only the second.
	s.SetUsers(users(56))
	open("198.51.100.2:5000")
	none("/56")
	// And back to /64 (0): the next connection finds three sources.
	s.SetUsers(users(0))
	extra := open("[2001:db8:1:1::f]:40001")
	select {
	case id := <-closed:
		if id == extra {
			t.Fatalf("closed the connection in a known prefix")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("three sources after going back to /64, none closed")
	}
}
