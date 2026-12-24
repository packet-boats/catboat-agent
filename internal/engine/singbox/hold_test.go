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

// Held users keep their open connections and can open none, on dedicated
// inbounds and shared listeners, in multiplexed and QUIC sessions too; then
// they connect again. Removed users lose their connections. On an engine
// without route tags held users are deleted.
func TestDriverHold(t *testing.T) {
	d, v := testDriver(t)
	if !strings.Contains(v, "chantey") {
		t.Skipf("%s manages no VLESS or Hysteria2 users", v)
	}
	tags := !strings.Contains(v, "chantey.1")
	h := &holdHooks{}
	d.Hooks = h
	ctx := context.Background()
	echo := echoServer(t)

	serverKey, k1, k2, k3 := ssKey(t), ssKey(t), ssKey(t), ssKey(t)
	const id = "1b2c3d4e-0000-4000-8000-000000000001"
	certPEM, keyPEM := holdCert(t)
	q := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	ssm, ss, mux, vless, hy2, lsn := freePort(t), freePort(t), freePort(t), freePort(t), freePort(t), freePort(t)
	shared, sharedRule, sharedPath := "", "", ""
	if tags {
		shared = fmt.Sprintf(`,{"type":"shadowsocks","tag":"listener-1","listen":"127.0.0.1","listen_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q,"managed":true}`, lsn, serverKey)
		sharedRule, sharedPath = `,"ingress-r5"`, `,"/lsn":"listener-1"`
	}
	cfg := []byte(fmt.Sprintf(`{"log":{"level":"warn"},
"inbounds":[
 {"type":"shadowsocks","tag":"in-ss","listen":"127.0.0.1","listen_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q,"managed":true},
 {"type":"shadowsocks","tag":"in-mux","listen":"127.0.0.1","listen_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q,"managed":true,"multiplex":{"enabled":true}},
 {"type":"vless","tag":"in-vless","listen":"127.0.0.1","listen_port":%d,"users":[]},
 {"type":"hysteria2","tag":"in-hy2","listen":"127.0.0.1","listen_port":%d,"users":[],"tls":{"enabled":true,"certificate":%s,"key":%s}}%s],
"outbounds":[{"type":"direct","tag":"exit"}],
"services":[{"type":"ssm-api","tag":"ssm","listen":"127.0.0.1","listen_port":%d,"servers":{"/ss":"in-ss","/mux":"in-mux","/vless":"in-vless","/hy2":"in-hy2"%s}}],
"route":{"rules":[{"inbound":["in-ss","in-mux","in-vless","in-hy2"%s],"action":"route","outbound":"exit"},
 {"network":["tcp","udp"],"action":"reject"}]}}`, ss, serverKey, mux, serverKey, vless, hy2, q([]string{certPEM}), q([]string{keyPEM}), shared, ssm, sharedPath, sharedRule))
	rel := release(1, v, cfg)
	in := func(tag, path, user, cred string) ManagedInbound {
		return ManagedInbound{InboundTag: tag, SSMPath: path, SSMPort: uint32(ssm), Ingress: true, Users: map[string]string{user: cred}}
	}
	rel.ManagedInbounds = []ManagedInbound{in("in-ss", "/ss", "dev", k1), in("in-mux", "/mux", "dev", k2),
		in("in-vless", "/vless", "dev", id), in("in-hy2", "/hy2", "dev", "hy2-secret")}
	if tags {
		l := in("listener-1", "/lsn", "dev@r5", k3)
		l.Routes = map[string]string{"r5": "ingress-r5"}
		rel.ManagedInbounds = append(rel.ManagedInbounds, l)
	}
	deploy(t, d, rel, cfg)

	// The device's own client, with a local proxy for each protocol.
	ssOut := func(port int, key, extra string) string {
		return fmt.Sprintf(`"type":"shadowsocks","server":"127.0.0.1","server_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q%s`, port, serverKey+":"+key, extra)
	}
	protocols := []struct{ name, out string }{
		{"shadowsocks", ssOut(ss, k1, "")},
		{"shadowsocks multiplexed", ssOut(mux, k2, `,"multiplex":{"enabled":true,"protocol":"h2mux","max_connections":1}`)},
		{"vless", fmt.Sprintf(`"type":"vless","server":"127.0.0.1","server_port":%d,"uuid":%q`, vless, id)},
		{"hysteria2", fmt.Sprintf(`"type":"hysteria2","server":"127.0.0.1","server_port":%d,"password":"hy2-secret","tls":{"enabled":true,"insecure":true,"server_name":"example.com"}`, hy2)},
	}
	if tags {
		protocols = append(protocols, struct{ name, out string }{"shared listener", ssOut(lsn, k3, "")})
	}
	var ins, outs, rules []string
	ports := make([]int, len(protocols))
	for i, p := range protocols {
		ports[i] = freePort(t)
		ins = append(ins, fmt.Sprintf(`{"type":"mixed","tag":"in-%d","listen":"127.0.0.1","listen_port":%d}`, i, ports[i]))
		outs = append(outs, fmt.Sprintf(`{"tag":"out-%d",%s}`, i, p.out))
		rules = append(rules, fmt.Sprintf(`{"inbound":["in-%d"],"action":"route","outbound":"out-%d"}`, i, i))
	}
	startClient(t, d.binary(v), fmt.Sprintf(`{"log":{"level":"error"},"inbounds":[%s],"outbounds":[%s],"route":{"rules":[%s]}}`,
		strings.Join(ins, ","), strings.Join(outs, ","), strings.Join(rules, ",")), ports)

	open := make([]net.Conn, len(protocols))
	for i, p := range protocols {
		c, err := dialVia(ports[i], echo)
		if err == nil {
			err = roundTrip(c)
		}
		if err != nil {
			t.Fatalf("%s: %v", p.name, err)
		}
		defer c.Close()
		open[i] = c
	}
	refused := func(when string) {
		t.Helper()
		for i, p := range protocols {
			if !tags && p.name == "shadowsocks multiplexed" {
				continue // a stream in the session that stays open
			}
			c, err := dialVia(ports[i], echo)
			if err == nil {
				err = roundTrip(c)
				c.Close()
			}
			if err == nil {
				t.Errorf("%s: a new connection was admitted %s", p.name, when)
			}
		}
	}

	sent := func(in ManagedInbound) int64 {
		st, err := in.ssm().Stats(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st.UplinkBytes
	}
	opened := make([]int64, len(protocols))
	for i := range protocols {
		opened[i] = sent(rel.ManagedInbounds[i])
	}
	h.hold = true
	for range 2 { // a second sync finds the users held
		if err := d.Resync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	refused("while held")
	for i, p := range protocols {
		// An engine without route tags ends QUIC sessions with their user.
		before := sent(rel.ManagedInbounds[i])
		if err := roundTrip(open[i]); err != nil && (tags || p.name != "hysteria2") {
			t.Errorf("%s: the open connection ended while held: %v", p.name, err)
		}
		if after := sent(rel.ManagedInbounds[i]); tags && (before < opened[i] || after <= before) {
			t.Errorf("%s: %d bytes counted before the hold, then %d and %d", p.name, opened[i], before, after)
		}
	}
	for _, in := range rel.ManagedInbounds {
		want := map[string]string{}
		if tags {
			for name := range in.Users {
				want[name] = holdTag
			}
		}
		if got := ssmUsers(t, in.ssm()); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: users while held %v, want %v", in.InboundTag, got, want)
		}
	}

	h.hold = false
	if err := d.Resync(ctx); err != nil {
		t.Fatal(err)
	}
	for i, p := range protocols {
		c, err := dialVia(ports[i], echo)
		if err == nil {
			err = roundTrip(c)
			c.Close()
		}
		if err != nil {
			t.Errorf("%s: no new connection after the hold: %v", p.name, err)
		}
		if err := roundTrip(open[i]); err != nil && (tags || p.name != "hysteria2") {
			t.Errorf("%s: the open connection ended after the hold: %v", p.name, err)
		}
	}
	for _, in := range rel.ManagedInbounds {
		for name, tag := range ssmUsers(t, in.ssm()) {
			if tag != in.Routes[in.Route(name)] {
				t.Errorf("%s: %s has the tag %q after the hold", in.InboundTag, name, tag)
			}
		}
	}

	// An expired device is removed even while others would be held.
	h.hold, h.block = true, true
	if err := d.Resync(ctx); err != nil {
		t.Fatal(err)
	}
	refused("after the removal")
	if tags {
		for i, p := range protocols {
			if err := roundTrip(open[i]); err == nil {
				t.Errorf("%s: the open connection outlived its user", p.name)
			}
		}
	}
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
