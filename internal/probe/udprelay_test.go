// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// udpProxy is a SOCKS5 proxy that carries only UDP. relay is the address it
// gives: "" is the real one, anything else is sent as it is. It sends to
// destinations from egress, one per association, the last one repeated, and
// takes datagrams only from the address of the control connection.
type udpProxy struct {
	relay  string
	reply  byte // not 0: refuse UDP ASSOCIATE with it
	egress []string
	drop   bool // take datagrams and send nothing on

	mu      sync.Mutex
	clients []string // where each association came from
}

func (p *udpProxy) start(t *testing.T, user, pass string) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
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
			go p.serve(c, user, pass)
		}
	}()
	return l.Addr().String()
}

func (p *udpProxy) serve(c net.Conn, user, pass string) {
	defer c.Close()
	b := make([]byte, 512)
	if _, err := io.ReadFull(c, b[:3]); err != nil {
		return
	}
	c.Write([]byte{5, 2})
	io.ReadFull(c, b[:2])
	u := make([]byte, b[1])
	io.ReadFull(c, u)
	io.ReadFull(c, b[:1])
	w := make([]byte, b[0])
	io.ReadFull(c, w)
	if string(u) != user || string(w) != pass {
		c.Write([]byte{1, 1})
		return
	}
	c.Write([]byte{1, 0})
	if _, err := io.ReadFull(c, b[:10]); err != nil || b[1] != 3 {
		return
	}
	if p.reply != 0 {
		c.Write([]byte{5, p.reply, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	in, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer in.Close()
	client, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	p.mu.Lock()
	from := "127.0.0.1"
	if n := len(p.clients); len(p.egress) > 0 {
		from = p.egress[min(n, len(p.egress)-1)]
	}
	p.clients = append(p.clients, client)
	p.mu.Unlock()
	out, _ := net.ListenPacket("udp4", from+":0")
	defer out.Close()
	bnd := in.LocalAddr().(*net.UDPAddr)
	if p.relay != "" {
		given := net.ParseIP(p.relay)
		bnd = &net.UDPAddr{IP: given, Port: bnd.Port}
	}
	rep := append([]byte{5, 0, 0, 1}, bnd.IP.To4()...)
	c.Write(binary.BigEndian.AppendUint16(rep, uint16(bnd.Port)))
	go func() {
		q := make([]byte, 2048)
		var peer net.Addr
		for {
			n, a, err := in.ReadFrom(q)
			if err != nil {
				return
			}
			h, _, _ := net.SplitHostPort(a.String())
			if h != client || n < 10 || q[3] != 1 || p.drop {
				continue
			}
			if peer == nil {
				peer = a
				go func() {
					r := make([]byte, 2048)
					for {
						n, src, err := out.ReadFrom(r)
						if err != nil {
							return
						}
						s := src.(*net.UDPAddr)
						h := append([]byte{0, 0, 0, 1}, s.IP.To4()...)
						in.WriteTo(append(binary.BigEndian.AppendUint16(h, uint16(s.Port)), r[:n]...), peer)
					}
				}()
			}
			out.WriteTo(q[10:n], &net.UDPAddr{IP: net.IP(append([]byte{}, q[4:8]...)), Port: int(binary.BigEndian.Uint16(q[8:10]))})
		}
	}()
	io.Copy(io.Discard, c) // the association ends with its connection
}

func shortEchoWait(t *testing.T) {
	was := udpEchoWait
	udpEchoWait = 100 * time.Millisecond
	t.Cleanup(func() { udpEchoWait = was })
}

func TestUDPRelay(t *testing.T) {
	shortEchoWait(t)
	token := []byte("0123456789abcdef")
	echo := udpEcho(t, token)
	for _, c := range []struct {
		name   string
		proxy  *udpProxy
		pass   string
		value  string
		reason string // part of the failure
	}{
		{name: "relays", proxy: &udpProxy{}, value: "127.0.0.1"},
		{name: "unspecified relay address", proxy: &udpProxy{relay: "0.0.0.0"}, value: "127.0.0.1"},
		{name: "UDP leaves elsewhere", proxy: &udpProxy{egress: []string{"127.0.0.2"}}, value: "127.0.0.2"},
		{name: "UDP egress changes", proxy: &udpProxy{egress: []string{"127.0.0.2", "127.0.0.3"}}, value: "127.0.0.2, 127.0.0.3"},
		{name: "refuses", proxy: &udpProxy{reply: 7}, reason: "UDP ASSOCIATE refused: command not supported (reply 7)"},
		{name: "drops", proxy: &udpProxy{drop: true}, reason: "failed: no answer came back"},
		{name: "private relay address", proxy: &udpProxy{relay: "10.255.255.1"}, reason: "(a private address, which the proxy should not hand to this Host)"},
		{name: "wrong password", proxy: &udpProxy{}, pass: "wrong", reason: "the server refused the username and password"},
	} {
		t.Run(c.name, func(t *testing.T) {
			pass := "node-password"
			addr := c.proxy.start(t, "exit", pass)
			if c.pass != "" {
				pass = c.pass
			}
			r := UDPRelay(context.Background(), addr, "exit", pass, echo, token, "")
			switch {
			case c.reason == "" && (r.Err != nil || r.Value != c.value):
				t.Errorf("got %+v, want %s", r, c.value)
			case c.reason != "" && (r.Err == nil || r.Inconclusive || !strings.Contains(r.Err.Error(), c.reason)):
				t.Errorf("got %+v, want a failure with %q", r, c.reason)
			}
			if r.Err != nil && strings.Contains(r.Err.Error(), "node-password") {
				t.Errorf("the reason holds the password: %v", r.Err)
			}
		})
	}
}

// TestUDPRelaySource checks that the probe comes from the pinned source
// address, on the control connection and in datagrams.
func TestUDPRelaySource(t *testing.T) {
	shortEchoWait(t)
	token := []byte("0123456789abcdef")
	p := &udpProxy{}
	addr := p.start(t, "exit", "node-password")
	r := UDPRelay(context.Background(), addr, "exit", "node-password", udpEcho(t, token), token, "127.0.0.7")
	if r.Err != nil || r.Value != "127.0.0.1" {
		t.Fatalf("got %+v", r)
	}
	if strings.Join(p.clients, " ") != "127.0.0.7 127.0.0.7" {
		t.Errorf("the proxy saw %v, want 127.0.0.7 twice", p.clients)
	}
}

// TestUDPRelayNoEcho: when the echo doesn't answer the Host either, nothing
// shows that the proxy can't carry UDP.
func TestUDPRelayNoEcho(t *testing.T) {
	shortEchoWait(t)
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	addr := (&udpProxy{}).start(t, "exit", "node-password")
	r := UDPRelay(context.Background(), addr, "exit", "node-password", silent.LocalAddr().String(), []byte("0123456789abcdef"), "")
	if r.Err == nil || !r.Inconclusive || !strings.Contains(r.Err.Error(), "doesn't answer this Host directly either") {
		t.Fatalf("got %+v, want inconclusive", r)
	}
}

// TestEngineUDPNode checks that the probe and the real engine agree on
// which SOCKS5 Nodes carry UDP: a route's UDP through the engine's SOCKS5
// outbound arrives exactly when UDPRelay says so, from the same address.
// Set CATBOAT_TEST_SINGBOX to a sing-box (Chantey) binary.
func TestEngineUDPNode(t *testing.T) {
	bin := os.Getenv("CATBOAT_TEST_SINGBOX")
	if bin == "" {
		t.Skip("CATBOAT_TEST_SINGBOX is not set")
	}
	shortEchoWait(t)
	token := []byte("0123456789abcdef")
	echo := udpEcho(t, token)
	for _, c := range []struct {
		name  string
		proxy *udpProxy
	}{
		{"relays", &udpProxy{}},
		{"unspecified relay address", &udpProxy{relay: "0.0.0.0"}},
		{"UDP leaves elsewhere", &udpProxy{egress: []string{"127.0.0.2"}}},
		{"refuses", &udpProxy{reply: 7}},
		{"private relay address", &udpProxy{relay: "10.255.255.1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			node := c.proxy.start(t, "exit", "node-password")
			_, portStr, _ := net.SplitHostPort(node)
			nodePort, _ := strconv.Atoi(portStr)
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			entry := l.Addr().String()
			entryPort := l.Addr().(*net.TCPAddr).Port
			l.Close()
			raw, _ := json.Marshal(map[string]any{
				"log": map[string]any{"level": "warn"},
				"inbounds": []any{map[string]any{"type": "socks", "tag": "probe", "listen": "127.0.0.1", "listen_port": entryPort,
					"users": []any{map[string]any{"username": "probe", "password": "probe-password"}}}},
				"outbounds": []any{map[string]any{"type": "socks", "tag": "node", "version": "5", "server": "127.0.0.1", "server_port": nodePort,
					"username": "exit", "password": "node-password"}},
			})
			path := filepath.Join(t.TempDir(), "config.json")
			os.WriteFile(path, raw, 0o600)
			cmd := exec.Command(bin, "run", "-c", path)
			cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
				if conn, err := net.Dial("tcp4", entry); err == nil {
					conn.Close()
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("engine did not start")
				}
			}
			ctx := context.Background()
			probed := UDPRelay(ctx, node, "exit", "node-password", echo, token, "")
			seen, _, err := UDPEchoVia(ctx, entry, "probe", "probe-password", echo, token)
			if (probed.Err == nil) != (err == nil) || probed.Value != seen {
				t.Errorf("the probe got %+v, the engine %q, %v", probed, seen, err)
			}
		})
	}
}
