// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestStableIPv6(t *testing.T) {
	const (
		linkLocal = "fe80000000000000021122fffe334455 02 40 20 80     eth0"
		ula       = "fd00000000000000000000000000000a 02 40 00 80     eth0"
		temporary = "20010db8000a00010a1b2c3d4e5f6071 02 40 00 01     eth0"
		deprec    = "20010db8000a00010000000000000005 02 40 00 20     eth0"
		tentative = "20010db8000a00010000000000000006 02 40 00 40     eth0"
		slaac     = "20010db8000a0001021122fffe334455 02 40 00 00     eth0"
		static    = "20010db8000a00010000000000000010 02 40 00 80     eth0"
		loopback  = "00000000000000000000000000000001 01 80 10 80       lo"
	)
	for _, c := range []struct {
		lines []string
		want  string
	}{
		{[]string{linkLocal, ula, temporary, deprec, tentative, slaac, static, loopback}, "2001:db8:a:1::10/64"},
		{[]string{linkLocal, temporary, slaac}, "2001:db8:a:1:211:22ff:fe33:4455/64"},
		{[]string{linkLocal, ula, temporary, deprec, tentative, loopback}, ""},
		{[]string{"garbage", "", "20010db8 02 40 00 80 eth0"}, ""},
	} {
		got, err := stableIPv6(strings.NewReader(strings.Join(c.lines, "\n")))
		if c.want == "" {
			if err == nil {
				t.Errorf("%v: got %s, want none", c.lines, got)
			}
			continue
		}
		if err != nil || got.String() != c.want {
			t.Errorf("%v: got %s %v, want %s", c.lines, got, err, c.want)
		}
	}
}

// The loopback address stands in for the stable one; on a machine without
// IPv6 the IPv4 one does.
func TestIPv6Outbound(t *testing.T) {
	loop := "::1"
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Log("no IPv6 here, so over IPv4:", err)
		loop, ipv6Network = "127.0.0.1", "tcp4"
		defer func() { ipv6Network = "tcp6" }()
		if l, err = net.Listen("tcp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	seen, pad, stall := loop, true, false
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := map[string]string{"ip": seen}
		if r.URL.Query().Get("pad") != "" {
			if stall {
				w.Header().Set("Content-Length", "100000")
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(`{"ip":"` + loop + `","pad":"`))
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
			if pad {
				out["pad"] = strings.Repeat("x", PadSize)
			}
		}
		json.NewEncoder(w).Encode(out)
	}))
	srv.Listener = l
	srv.StartTLS()
	defer srv.Close()
	url := srv.URL + "/v1/echo"
	ca := srv.Certificate()
	ctx := context.Background()
	stable := netip.MustParseAddr(loop)

	if r := IPv6Outbound(ctx, url, ca, stable); r.Err != nil || r.Value != loop {
		t.Fatalf("padded: %+v", r)
	}
	pad = false
	if r := IPv6Outbound(ctx, url, ca, stable); r.Err != nil {
		t.Fatalf("an echo endpoint that doesn't pad: %+v", r)
	}
	seen = "2001:db8::99"
	if r := IPv6Outbound(ctx, url, ca, stable); r.Err == nil || r.Inconclusive || !strings.Contains(r.Err.Error(), "rewrites") {
		t.Fatalf("rewritten source: %+v", r)
	}
	seen, stall = loop, true
	PadTimeout = 500 * time.Millisecond
	defer func() { PadTimeout = 15 * time.Second }()
	if r := IPv6Outbound(ctx, url, ca, stable); r.Err == nil || r.Inconclusive || !strings.Contains(r.Err.Error(), "Packet Too Big") {
		t.Fatalf("stalled large answer: %+v", r)
	}
	if r := IPv6Outbound(ctx, url, ca, netip.Addr{}); r.Err == nil || r.Inconclusive {
		t.Fatalf("no stable address: %+v", r)
	}
}
