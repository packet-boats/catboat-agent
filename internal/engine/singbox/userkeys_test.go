// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// holdHooks holds or removes every user, as fail-closed and an expiry do.
type holdHooks struct {
	noHooks
	hold, block bool
}

func (h *holdHooks) Effective(_ ManagedInbound, u map[string]string) (map[string]string, map[string]string) {
	switch {
	case h.block:
		return nil, nil
	case h.hold:
		return nil, u
	}
	return u, nil
}

func TestEngineNames(t *testing.T) {
	alias := func(device, key string) string {
		n := engineNames(map[string]SSMUser{"d": {UPSK: "other"}}, map[string]string{"d": key, "d~0": "other"})["d"]
		return device + strings.TrimPrefix(n, "d")
	}
	type m = map[string]string
	for _, c := range []struct {
		name                string
		present, want, held m
		names               m
	}{
		{"new", m{}, m{"d": "k2", "d~1": "k1"}, nil, m{"d": "d", "d~1": "d~1"}},
		{"key changed with a grace", m{"d": "k1"}, m{"d": "k2", "d~1": "k1"}, nil, m{"d": alias("d", "k2"), "d~1": "d"}},
		{"grace ended", m{"d": "k1", alias("d", "k2"): "k2"}, m{"d": "k2"}, nil, m{"d": alias("d", "k2")}},
		{"changed again", m{alias("d", "k2"): "k2"}, m{"d": "k3", "d~2": "k2"}, nil, m{"d": "d", "d~2": alias("d", "k2")}},
		{"key changed without a grace", m{"d": "k1"}, m{"d": "k2"}, nil, m{"d": "d"}},
		{"as an earlier Agent left it", m{"d": "k2", "d~1": "k1"}, m{"d": "k2", "d~1": "k1"}, nil, m{"d": "d", "d~1": "d~1"}},
		{"routes and devices apart", m{"d@r1": "k1", "e@r1": "k2"}, m{"d@r1": "k2", "d@r2": "k1", "d~1@r1": "k1"}, nil,
			m{"d@r1": alias("d", "k2") + "@r1", "d@r2": "d@r2", "d~1@r1": "d@r1"}},
		{"held", m{"d": "k1", alias("d", "k2"): "k2"}, nil, m{"d": "k2", "d~1": "k1"}, m{"d": alias("d", "k2"), "d~1": "d"}},
		{"an engine that does not list keys", m{"d": ""}, m{"d": "k1", "d~1": "k0"}, nil, m{"d": "d", "d~1": "d~1"}},
	} {
		present := map[string]SSMUser{}
		for n, k := range c.present {
			present[n] = SSMUser{Username: n, UPSK: k}
		}
		if got := engineNames(present, c.want, c.held); !maps.Equal(got, c.names) {
			t.Errorf("%s: %v, want %v", c.name, got, c.names)
		}
	}
	if n := alias("d", "k2"); n == "d" || deviceRoute(n+"@r1") != "d@r1" {
		t.Errorf("the name for a new key is %q", n)
	}
}

// userLab is an engine that serves one device over each protocol: on four
// inbounds of their own and, on an engine with route tags, on two routes of
// shared listeners, one of them multiplexed.
type userLab struct {
	d         *Driver
	rel       Release
	echo      string
	tags      bool // the engine has route tags
	protocols []labProtocol
}

type labProtocol struct {
	name string
	mux  bool // a session that carries many connections
	out  func(key string) string
	key  func() string
}

func newUserLab(t *testing.T) *userLab {
	d, v := testDriver(t)
	if !strings.Contains(v, "chantey") {
		t.Skipf("%s manages no VLESS or Hysteria2 users", v)
	}
	l := &userLab{d: d, echo: echoServer(t), tags: !strings.Contains(v, "chantey.1")}
	serverKey, ssm := ssKey(t), freePort(t)
	cert, key := holdCert(t)
	pems := func(s string) string { b, _ := json.Marshal([]string{s}); return string(b) }
	ss := func(port int, extra string) func(string) string {
		return func(key string) string {
			return fmt.Sprintf(`"type":"shadowsocks","server":"127.0.0.1","server_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q%s`, port, serverKey+":"+key, extra)
		}
	}
	const h2mux = `,"multiplex":{"enabled":true,"protocol":"h2mux","max_connections":1}`
	newSS := func() string { return ssKey(t) }

	var inbounds, tags, paths []string
	var managedIns []ManagedInbound
	add := func(name, tag, in string, mux bool, route string, out func(int) func(string) string, key func() string) {
		port := freePort(t)
		inbounds = append(inbounds, fmt.Sprintf(`{"tag":%q,"listen":"127.0.0.1","listen_port":%d,%s}`, tag, port, in))
		paths = append(paths, fmt.Sprintf(`"/%s":%q`, tag, tag))
		m := ManagedInbound{InboundTag: tag, SSMPath: "/" + tag, SSMPort: uint32(ssm), Ingress: true}
		user := "dev"
		if route != "" {
			m.Routes = map[string]string{route: "ingress-" + route}
			user = ListenerUserName(user, route)
			tag = "ingress-" + route
		}
		tags = append(tags, fmt.Sprintf("%q", tag))
		m.Users = map[string]string{user: key()}
		l.protocols = append(l.protocols, labProtocol{name, mux, out(port), key})
		managedIns = append(managedIns, m)
	}
	managed := fmt.Sprintf(`"type":"shadowsocks","method":"2022-blake3-aes-128-gcm","password":%q,"managed":true`, serverKey)
	plainSS := func(port int) func(string) string { return ss(port, "") }
	muxSS := func(port int) func(string) string { return ss(port, h2mux) }
	add("shadowsocks", "in-ss", managed, false, "", plainSS, newSS)
	add("shadowsocks multiplexed", "in-mux", managed+`,"multiplex":{"enabled":true}`, true, "", muxSS, newSS)
	add("vless", "in-vless", `"type":"vless","users":[]`, false, "", func(port int) func(string) string {
		return func(id string) string {
			return fmt.Sprintf(`"type":"vless","server":"127.0.0.1","server_port":%d,"uuid":%q`, port, id)
		}
	}, func() string {
		b := make([]byte, 16)
		rand.Read(b)
		b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
		return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	})
	add("hysteria2", "in-hy2", fmt.Sprintf(`"type":"hysteria2","users":[],"tls":{"enabled":true,"certificate":%s,"key":%s}`, pems(cert), pems(key)), true, "",
		func(port int) func(string) string {
			return func(pw string) string {
				return fmt.Sprintf(`"type":"hysteria2","server":"127.0.0.1","server_port":%d,"password":%q,"tls":{"enabled":true,"insecure":true,"server_name":"example.com"}`, port, pw)
			}
		}, newSS)
	if l.tags {
		add("shared listener", "listener-1", managed, false, "r5", plainSS, newSS)
		add("shared listener multiplexed", "listener-2", managed+`,"multiplex":{"enabled":true}`, true, "r6", muxSS, newSS)
	}
	cfg := []byte(fmt.Sprintf(`{"log":{"level":"warn"},"inbounds":[%s],"outbounds":[{"type":"direct","tag":"exit"}],
"services":[{"type":"ssm-api","tag":"ssm","listen":"127.0.0.1","listen_port":%d,"servers":{%s}}],
"route":{"rules":[{"inbound":[%s],"action":"route","outbound":"exit"},{"network":["tcp","udp"],"action":"reject"}]}}`,
		strings.Join(inbounds, ","), ssm, strings.Join(paths, ","), strings.Join(tags, ",")))
	l.rel = release(1, v, cfg)
	l.rel.ManagedInbounds = managedIns
	deploy(t, d, l.rel, cfg)
	return l
}

// keys are the device's credentials, by protocol.
func (l *userLab) keys() []string {
	out := make([]string, len(l.protocols))
	for i, in := range l.rel.ManagedInbounds {
		for _, k := range in.Users {
			out[i] = k
		}
	}
	return out
}

func (l *userLab) newKeys() []string {
	out := make([]string, len(l.protocols))
	for i, p := range l.protocols {
		out[i] = p.key()
	}
	return out
}

// labClient is a client of the device's own, with a local proxy for each
// protocol and one connection it keeps open through each.
type labClient struct {
	l     *userLab
	ports []int
	open  []net.Conn
}

func (l *userLab) client(t *testing.T, keys []string) *labClient {
	t.Helper()
	c := &labClient{l: l}
	var ins, outs, rules []string
	for i, p := range l.protocols {
		c.ports = append(c.ports, freePort(t))
		ins = append(ins, fmt.Sprintf(`{"type":"mixed","tag":"in-%d","listen":"127.0.0.1","listen_port":%d}`, i, c.ports[i]))
		outs = append(outs, fmt.Sprintf(`{"tag":"out-%d",%s}`, i, p.out(keys[i])))
		rules = append(rules, fmt.Sprintf(`{"inbound":["in-%d"],"action":"route","outbound":"out-%d"}`, i, i))
	}
	startClient(t, l.d.binary(l.rel.EngineVersion), fmt.Sprintf(`{"log":{"level":"error"},"inbounds":[%s],"outbounds":[%s],"route":{"rules":[%s]}}`,
		strings.Join(ins, ","), strings.Join(outs, ","), strings.Join(rules, ",")), c.ports)
	for i, p := range l.protocols {
		conn, err := dialVia(c.ports[i], l.echo)
		if err == nil {
			err = roundTrip(conn)
		}
		if err != nil {
			t.Fatalf("%s: %v", p.name, err)
		}
		t.Cleanup(func() { conn.Close() })
		c.open = append(c.open, conn)
	}
	return c
}

// check says for every protocol whether a new connection works, and whether
// the open one does. A protocol that skip names is left out.
func (c *labClient) check(t *testing.T, when string, admitted, alive bool, skip func(labProtocol) bool) {
	t.Helper()
	for i, p := range c.l.protocols {
		if skip != nil && skip(p) {
			continue
		}
		conn, err := dialVia(c.ports[i], c.l.echo)
		if err == nil {
			err = roundTrip(conn)
			conn.Close()
		}
		if (err == nil) != admitted {
			t.Errorf("%s, %s: a new connection: admitted %v, want %v (%v)", when, p.name, err == nil, admitted, err)
		}
		if err := roundTrip(c.open[i]); (err == nil) != alive {
			t.Errorf("%s, %s: the open connection: alive %v, want %v (%v)", when, p.name, err == nil, alive, err)
		}
	}
}

// Held users keep their open connections and can open none, on inbounds of
// one route and shared listeners, in multiplexed and QUIC sessions too; then
// they connect again. Removed users lose their connections. On an engine
// without route tags held users are deleted, which ends QUIC sessions and
// leaves other multiplexed ones open to new streams.
func TestDriverHold(t *testing.T) {
	l := newUserLab(t)
	d, ctx, h := l.d, context.Background(), &holdHooks{}
	d.Hooks = h
	c := l.client(t, l.keys())
	untagged := func(p labProtocol) bool { return p.mux && !l.tags }
	sync := func(hold, block bool) {
		t.Helper()
		h.hold, h.block = hold, block
		if err := d.Resync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	sent := func() (n []int64) {
		for _, in := range l.rel.ManagedInbounds {
			st, err := in.ssm().Stats(ctx)
			if err != nil {
				t.Fatal(err)
			}
			n = append(n, st.UplinkBytes)
		}
		return n
	}

	before := sent()
	sync(true, false)
	sync(true, false) // finds the users held
	c.check(t, "held", false, true, untagged)
	after := sent()
	for i, in := range l.rel.ManagedInbounds {
		want := map[string]string{}
		if l.tags {
			for name := range in.Users {
				want[name] = holdTag
			}
			if after[i] <= before[i] {
				t.Errorf("%s: %d bytes counted before the hold and %d in it", in.InboundTag, before[i], after[i])
			}
		}
		if got := ssmUsers(t, in.ssm()); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: users while held %v, want %v", in.InboundTag, got, want)
		}
	}

	sync(false, false)
	c.check(t, "after the hold", true, true, untagged)
	for _, in := range l.rel.ManagedInbounds {
		for name, tag := range ssmUsers(t, in.ssm()) {
			if tag != in.Routes[in.Route(name)] {
				t.Errorf("%s: %s has the tag %q after the hold", in.InboundTag, name, tag)
			}
		}
	}

	// An expired device is removed even while others would be held.
	sync(true, true)
	if l.tags {
		c.check(t, "removed", false, false, nil)
	}
}

// A device's old key works until its grace ends, in sessions that were open
// when the key changed too. Then everything opened with it ends, while what
// the new key opened goes on. A key that changes without a grace ends at
// once.
func TestDriverKeyChange(t *testing.T) {
	l := newUserLab(t)
	if !l.tags {
		t.Skip("this engine leaves a removed user's connections to the Agent")
	}
	ctx := context.Background()
	sync := func(keys, previous []string) {
		t.Helper()
		users := map[string]map[string]string{}
		for i, in := range l.rel.ManagedInbounds {
			users[in.InboundTag] = map[string]string{}
			for user := range in.Users {
				users[in.InboundTag][user] = keys[i]
				if previous != nil {
					device, route, listener := strings.Cut(user, "@")
					old := device + "~0123456789ab"
					if listener {
						old = ListenerUserName(old, route)
					}
					users[in.InboundTag][old] = previous[i]
				}
			}
		}
		for range 2 { // the second finds nothing to do
			if err := l.d.SyncUsers(ctx, users); err != nil {
				t.Fatal(err)
			}
		}
		for i, in := range l.rel.ManagedInbounds {
			have, err := in.ssm().Users(ctx)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]bool{}
			for _, u := range have {
				got[u.UPSK] = true
			}
			if n := len(users[in.InboundTag]); len(have) != n || len(got) != n || !got[keys[i]] {
				t.Errorf("%s: users %v, want %v", in.InboundTag, have, users[in.InboundTag])
			}
		}
	}
	k1, k2, k3 := l.keys(), l.newKeys(), l.newKeys()

	old := l.client(t, k1)
	sync(k2, k1)
	old.check(t, "the old key in its grace", true, true, nil)
	cur := l.client(t, k2)
	sync(k2, nil)
	old.check(t, "the old key after its grace", false, false, nil)
	cur.check(t, "the new key", true, true, nil)

	// The engine user that holds k2 is not named after the device alone.
	sync(k3, k2)
	cur.check(t, "the second key in its grace", true, true, nil)
	last := l.client(t, k3)
	sync(l.newKeys(), nil)
	cur.check(t, "the second key, replaced", false, false, nil)
	last.check(t, "the third key, replaced", false, false, nil)
}

func echoServer(t *testing.T) string {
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
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().String()
}

func startClient(t *testing.T, bin, cfg string, ports []int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "client.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	cmd := exec.Command(bin, "run", "-c", path)
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Logf("client:\n%s", log.String())
		}
	})
	for _, p := range ports {
		for end := time.Now().Add(10 * time.Second); !listening(p); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("the client does not listen on %d", p)
			}
		}
	}
}

// dialVia opens a connection to addr through a local HTTP proxy.
func dialVia(port int, addr string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
	var head []byte
	for b := make([]byte, 1); !bytes.HasSuffix(head, []byte("\r\n\r\n")); head = append(head, b...) {
		if _, err := c.Read(b); err != nil {
			c.Close()
			return nil, err
		}
	}
	if !bytes.Contains(head, []byte(" 200 ")) {
		c.Close()
		return nil, fmt.Errorf("proxy: %q", head)
	}
	return c, nil
}

func roundTrip(c net.Conn) error {
	c.SetDeadline(time.Now().Add(3 * time.Second))
	msg := []byte(time.Now().Format(time.RFC3339Nano))
	if _, err := c.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("echo %q, want %q", got, msg)
	}
	return nil
}

func holdCert(t *testing.T) (certPEM, keyPEM string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}))
}
