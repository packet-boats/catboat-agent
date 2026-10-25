// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bytes"
	"context"
	"net"
	"testing"
)

// udpEcho answers requests as the control plane's UDP echo endpoint does.
func udpEcho(t *testing.T, token []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			want := append([]byte(UDPEchoMagic), token...)
			if n < UDPEchoRequestSize || !bytes.HasPrefix(buf[:n], want) {
				continue
			}
			pc.WriteTo(append(want, from.String()...), from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestUDPOutbound(t *testing.T) {
	token := []byte("0123456789abcdef")
	r := UDPOutbound(context.Background(), udpEcho(t, token), token, "")
	if r.Err != nil || r.Value != "127.0.0.1" {
		t.Fatalf("got %+v, want 127.0.0.1", r)
	}
	r = UDPOutbound(context.Background(), udpEcho(t, token), token, "127.0.0.1")
	if r.Err != nil || r.Value != "127.0.0.1" {
		t.Fatalf("from a source address: got %+v", r)
	}
}

func TestUDPOutboundNothingListens(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	r := UDPOutbound(context.Background(), addr, []byte("token"), "")
	if r.Err == nil || !r.Inconclusive {
		t.Fatalf("got %+v, want an inconclusive failure", r)
	}
}

func TestIPv6EgressWithoutAddress(t *testing.T) {
	addrs := func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("203.0.113.5"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("fd00::5"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
		}, nil
	}
	r := IPv6Egress(context.Background(), "https://cp.example:8444/v1/echo", nil, addrs)
	if r.Err == nil || r.Inconclusive {
		t.Fatalf("got %+v, want a definite failure", r)
	}
}

func TestHasGlobalIPv6(t *testing.T) {
	global := &net.IPNet{IP: net.ParseIP("2001:db8:a::10"), Mask: net.CIDRMask(64, 128)}
	if !hasGlobalIPv6([]net.Addr{global}) {
		t.Fatal("2001:db8:a::10 is a global address")
	}
	if hasGlobalIPv6([]net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.1"), Mask: net.CIDRMask(8, 32)}}) {
		t.Fatal("an IPv4 address is not")
	}
}
