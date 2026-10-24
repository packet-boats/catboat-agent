// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
)

type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) { return *(v.(*[]byte)), nil }
func (rawCodec) Unmarshal(data []byte, v any) error {
	p := v.(*[]byte)
	*p = append((*p)[:0], data...)
	return nil
}
func (rawCodec) Name() string { return "proto" }

// fakeAPI answers CloseConnection like the engine's API Service and sends
// the IDs it was asked to close.
func fakeAPI(t *testing.T, closed chan<- string) uint32 {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.ForceServerCodec(rawCodec{}), grpc.UnknownServiceHandler(func(_ any, st grpc.ServerStream) error {
		var in []byte
		if err := st.RecvMsg(&in); err != nil {
			return err
		}
		if m, _ := grpc.MethodFromServerStream(st); m == "/daemon.StartedService/CloseConnection" {
			_, _, n := protowire.ConsumeTag(in)
			id, _ := protowire.ConsumeString(in[n:])
			closed <- id
		}
		out := []byte{}
		return st.SendMsg(&out)
	}))
	go srv.Serve(l)
	t.Cleanup(srv.Stop)
	return uint32(l.Addr().(*net.TCPAddr).Port)
}

func TestFallbackGuard(t *testing.T) {
	s, _ := newService(t)
	closed := make(chan string, 8)
	tr := s.trk
	tr.restart(singbox.View{})
	tr.conns, tr.routes, tr.ingress = map[string]*conn{}, map[string]string{"in-1": "r1"}, map[string]bool{"in-1": true}
	tr.guards = map[string]singbox.FallbackGuard{"fallback-1": {InboundTag: "fallback-1", RouteInstanceID: "r1", MaxConnectionBytes: 4 << 20}}
	tr.api = singbox.API{Port: fakeAPI(t, closed), Secret: "s"}
	old := fallbackAuditEvery
	fallbackAuditEvery = 200 * time.Millisecond
	t.Cleanup(func() { fallbackAuditEvery = old })

	conn := func(id, inbound, user string, total int64) *singbox.ConnInfo {
		return &singbox.ConnInfo{ID: id, Inbound: inbound, User: user, Source: "127.0.0.1:5000", DownlinkTotal: total}
	}
	// A device's handshake passes through the fallback inbound with a few
	// kilobytes, and a device moves far more on its own inbound: neither
	// is closed.
	tr.event(singbox.ConnEvent{Type: 0, ID: "hs", Conn: conn("hs", "fallback-1", "", 1500)})
	tr.event(singbox.ConnEvent{Type: 2, ID: "hs", Conn: conn("hs", "fallback-1", "", 2000)})
	tr.event(singbox.ConnEvent{Type: 0, ID: "dev", Conn: conn("dev", "in-1", "dev", 0)})
	tr.event(singbox.ConnEvent{Type: 1, ID: "dev", DownDelta: 64 << 20})
	// A connection that is not from a device downloads through the
	// fallback: closed once past 4 MiB, once.
	tr.event(singbox.ConnEvent{Type: 0, ID: "fb", Conn: conn("fb", "fallback-1", "", 1000)})
	tr.event(singbox.ConnEvent{Type: 1, ID: "fb", DownDelta: 3 << 20})
	select {
	case id := <-closed:
		t.Fatalf("closed %s under the limit", id)
	case <-time.After(100 * time.Millisecond):
	}
	tr.event(singbox.ConnEvent{Type: 1, ID: "fb", DownDelta: 2 << 20})
	tr.event(singbox.ConnEvent{Type: 1, ID: "fb", DownDelta: 1 << 20})
	select {
	case id := <-closed:
		if id != "fb" {
			t.Fatalf("closed %s", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the fallback connection over the limit was not closed")
	}
	select {
	case id := <-closed:
		t.Fatalf("closed %s again", id)
	case <-time.After(100 * time.Millisecond):
	}
	closings := func(want int) []string {
		deadline := time.Now().Add(2 * time.Second)
		for {
			var got []string
			for _, e := range s.Audit.Pending(10) {
				if e.Action == "reality.fallback.closed" && e.ResourceType == "route_instance" && e.ResourceID == "r1" {
					got = append(got, fmt.Sprint(e.Payload["closed_connections"]))
				}
			}
			if len(got) >= want || time.Now().After(deadline) {
				return got
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if got := closings(1); !slices.Equal(got, []string{"1"}) {
		t.Fatalf("audit events after the first closing: %v", got)
	}
	// Two more within the minute make one more event that counts both.
	tr.event(singbox.ConnEvent{Type: 0, ID: "fb2", Conn: conn("fb2", "fallback-1", "", 5<<20)})
	tr.event(singbox.ConnEvent{Type: 0, ID: "fb3", Conn: conn("fb3", "fallback-1", "", 6<<20)})
	<-closed
	<-closed
	if got := closings(2); !slices.Equal(got, []string{"1", "2"}) {
		t.Fatalf("audit events: %v", got)
	}
}
