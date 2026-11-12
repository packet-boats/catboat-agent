// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package latency

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func init() {
	Spacing, UDPSpacing, UDPWait = time.Millisecond, time.Millisecond, 300*time.Millisecond
}

// freePort finds a port free for both TCP and UDP on 127.0.0.1.
func freePort(t *testing.T) uint32 {
	for range 20 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		if u, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
			u.Close()
			return uint32(port)
		}
	}
	t.Fatal("no free port")
	return 0
}

func TestResponderAndMeasure(t *testing.T) {
	r := &Responder{Source: "127.0.0.1"}
	defer r.Close()
	port := freePort(t)
	token := []byte("tok")
	if err := r.Configure(port, []string{"127.0.0.1"}, token, ""); err != nil {
		t.Fatal(err)
	}
	if p, on, err := r.Status(); p != port || !on || err != nil {
		t.Fatalf("status %d %v %v", p, on, err)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	res := Measure(context.Background(), Target{Kind: "host", Address: addr, Token: token, TCPSamples: 5, UDPSamples: 10}, "127.0.0.1")
	if res.Err != nil || len(res.RTTs) != 5 || res.TCPSent != 5 || res.Family != "ipv4" {
		t.Fatalf("tcp: %+v", res)
	}
	if res.UDPSent != 10 || res.UDPReceived != 10 {
		t.Fatalf("udp: sent %d, received %d", res.UDPSent, res.UDPReceived)
	}
	if res.Percentile(.5) > res.Percentile(.95) || res.Percentile(.95) != res.RTTs[4] {
		t.Fatalf("percentiles %v", res.RTTs)
	}

	// A wrong token, or a Host not allowed, gets no answer over UDP; TCP
	// handshakes still complete, since the kernel answers them.
	res = Measure(context.Background(), Target{Kind: "host", Address: addr, Token: []byte("other"), TCPSamples: 2, UDPSamples: 5}, "")
	if res.Err != nil || res.UDPSent != 5 || res.UDPReceived != 0 {
		t.Fatalf("wrong token: %+v", res)
	}
	if err := r.Configure(port, []string{"192.0.2.1"}, token, ""); err != nil {
		t.Fatal(err)
	}
	res = Measure(context.Background(), Target{Kind: "host", Address: addr, Token: token, TCPSamples: 1, UDPSamples: 5}, "")
	if res.UDPReceived != 0 {
		t.Fatalf("not allowed: %+v", res)
	}

	// Stopped, nothing answers.
	r.Configure(0, nil, nil, "")
	res = Measure(context.Background(), Target{Kind: "host", Address: addr, TCPSamples: 2, UDPSamples: 5}, "")
	if res.Err == nil || len(res.RTTs) != 0 || res.UDPSent != 0 {
		t.Fatalf("stopped: %+v", res)
	}
}

// With a pinned source address the responder also listens on the stable
// IPv6 address (127.0.0.2 stands in for it), and a check dials from the
// source of the target's family.
func TestResponderSecondAddress(t *testing.T) {
	r := &Responder{Source: "127.0.0.1"}
	defer r.Close()
	port := freePort(t)
	token := []byte("tok")
	if err := r.Configure(port, []string{"127.0.0.1", "127.0.0.3"}, token, "127.0.0.2"); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "127.0.0.2"} {
		addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
		res := Measure(context.Background(), Target{Kind: "host", Address: addr, Token: token, TCPSamples: 1, UDPSamples: 3}, "", "127.0.0.3")
		if res.Err != nil || res.UDPReceived != 3 {
			t.Fatalf("%s: %+v", host, res)
		}
	}
	// The first source of the target's family is used: an IPv6 source
	// doesn't stop the IPv4 one, and one not allowed gets no answer.
	addr := net.JoinHostPort("127.0.0.2", strconv.Itoa(int(port)))
	res := Measure(context.Background(), Target{Kind: "host", Address: addr, Token: token, TCPSamples: 1, UDPSamples: 3}, "2001:db8::1", "127.0.0.4")
	if res.Err != nil || res.UDPReceived != 0 {
		t.Fatalf("from a source not allowed: %+v", res)
	}
	// Without the second address it stops listening there.
	if err := r.Configure(port, []string{"127.0.0.1"}, token, ""); err != nil {
		t.Fatal(err)
	}
	if res := Measure(context.Background(), Target{Kind: "host", Address: addr, TCPSamples: 1}); res.Err == nil {
		t.Fatalf("still listening on the second address: %+v", res)
	}
}

func TestResponderPortInUse(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	r := &Responder{Source: "127.0.0.1"}
	defer r.Close()
	port := uint32(l.Addr().(*net.TCPAddr).Port)
	if err := r.Configure(port, nil, nil, ""); err == nil {
		t.Fatal("listened on a port in use")
	}
	if p, on, err := r.Status(); p != port || on || err == nil {
		t.Fatalf("status %d %v %v", p, on, err)
	}
}

// socksServer answers the SOCKS5 greeting and a username and password. To a
// client that offers only "no authentication" it answers that no method
// will do, and closes.
func socksServer(t *testing.T, user, pass string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				hello := make([]byte, 3)
				if _, err := io.ReadFull(c, hello); err != nil {
					return
				}
				if hello[2] != 2 {
					c.Write([]byte{5, 0xff})
					return
				}
				c.Write([]byte{5, 2})
				head := make([]byte, 2)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				u := make([]byte, head[1])
				io.ReadFull(c, u)
				n := make([]byte, 1)
				io.ReadFull(c, n)
				p := make([]byte, n[0])
				io.ReadFull(c, p)
				if string(u) == user && string(p) == pass {
					c.Write([]byte{1, 0})
				} else {
					c.Write([]byte{1, 1})
				}
			}()
		}
	}()
	return l.Addr().String()
}

func TestMeasureSOCKS(t *testing.T) {
	addr := socksServer(t, "u", "p")
	res := Measure(context.Background(), Target{Kind: "socks", Address: addr, Username: "u", Password: "p", TCPSamples: 3}, "")
	if res.Err != nil || len(res.RTTs) != 3 || res.Handshake <= 0 || res.UDPSent != 0 {
		t.Fatalf("socks: %+v", res)
	}
	res = Measure(context.Background(), Target{Kind: "socks", Address: addr, Username: "u", Password: "wrong", TCPSamples: 2}, "")
	if res.Err == nil || len(res.RTTs) != 2 || res.Handshake != 0 {
		t.Fatalf("refused: %+v", res)
	}
	// Without the password, the greeting alone: the Node's "no method will
	// do" still answers it.
	res = Measure(context.Background(), Target{Kind: "socks", Address: addr, TCPSamples: 2}, "")
	if res.Err != nil || len(res.RTTs) != 2 || res.Handshake <= 0 {
		t.Fatalf("no password: %+v", res)
	}
}
