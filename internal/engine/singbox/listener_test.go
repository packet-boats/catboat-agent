// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/packet-boats/catboat-agent/internal/portowner"
)

func TestConfigAddrs(t *testing.T) {
	cfg := []byte(`{"inbounds":[
		{"type":"shadowsocks","listen":"0.0.0.0","listen_port":443},
		{"type":"shadowsocks","listen":"0.0.0.0","listen_port":444,"network":"tcp"},
		{"type":"shadowsocks","listen":"0.0.0.0","listen_port":445,"network":"udp"},
		{"type":"vless","listen":"0.0.0.0","listen_port":446},
		{"type":"hysteria2","listen":"0.0.0.0","listen_port":446},
		{"type":"direct","listen":"127.0.0.1","listen_port":447}],
		"services":[{"type":"ssm-api","listen":"127.0.0.1","listen_port":9001}]}`)
	var got []string
	for _, a := range configAddrs(cfg) {
		got = append(got, a.String())
	}
	want := []string{"0.0.0.0:443/tcp", "0.0.0.0:443/udp", "0.0.0.0:444/tcp", "0.0.0.0:445/udp", "0.0.0.0:446/tcp",
		"0.0.0.0:446/udp", "127.0.0.1:447/tcp", "127.0.0.1:447/udp", "127.0.0.1:9001/tcp"}
	if !slices.Equal(got, want) {
		t.Errorf("addresses %v", got)
	}
	if got := listenPorts(cfg); !slices.Equal(got, []string{"0.0.0.0:443", "0.0.0.0:444", "0.0.0.0:446", "127.0.0.1:447", "127.0.0.1:9001"}) {
		t.Errorf("TCP: %v", got)
	}
	if got := udpPorts(cfg); !slices.Equal(got, []string{"0.0.0.0:445", "0.0.0.0:446"}) {
		t.Errorf("UDP only: %v", got)
	}
}

// holdPort holds a TCP port on loopback as another service would, and makes
// the port's holder look like owner.
func holdPort(t *testing.T, owners ...portowner.Owner) (int, net.Listener) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	port := l.Addr().(*net.TCPAddr).Port
	old := portHolders
	portHolders = func(proto string, p int) []portowner.Owner {
		if proto == "tcp" && p == port {
			return owners
		}
		return nil
	}
	t.Cleanup(func() { portHolders = old })
	return port, l
}

// A busy port names who holds it; a take-over accepts the ports its service
// holds, and only if it holds one.
func TestCheckPortsOwners(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	svc := portowner.Owner{PID: 812, Comm: "sing-box", Unit: "sing-box.service"}
	port, _ := holdPort(t, svc)
	cfg := config(port)
	_, err := d.checkPorts(cfg, "")
	if code(err) != "port_in_use" || !strings.Contains(err.Error(), fmt.Sprintf("127.0.0.1:%d/tcp sing-box pid 812 unit sing-box.service", port)) {
		t.Fatalf("busy port: %v", err)
	}
	held, err := d.checkPorts(cfg, "sing-box.service")
	if err != nil || !slices.Equal(held, []string{fmt.Sprintf("127.0.0.1:%d/tcp", port)}) {
		t.Fatalf("take-over: %v %v", held, err)
	}
	if _, err := d.checkPorts(cfg, "nginx.service"); code(err) != "takeover_mismatch" {
		t.Fatalf("take-over of a service holding none: %v", err)
	}
	if _, err := d.checkPorts(cfg, "catboat-agent.service"); code(err) != "takeover_mismatch" {
		t.Fatalf("take-over of the Agent: %v", err)
	}
	if _, err := d.checkPorts(config(freePort(t)), "sing-box.service"); code(err) != "takeover_mismatch" {
		t.Fatalf("take-over with every port free: %v", err)
	}

	// Another process shares the port: the take-over would not free it.
	other := portowner.Owner{PID: 900, Comm: "nginx", Unit: "nginx.service"}
	port2, _ := holdPort(t, svc, other)
	if _, err := d.checkPorts(config(port2), "sing-box.service"); code(err) != "port_in_use" || !strings.Contains(err.Error(), "nginx pid 900") {
		t.Fatalf("shared port: %v", err)
	}
	// No owner found (no /proc, or not root).
	port3, _ := holdPort(t)
	if _, err := d.checkPorts(config(port3), ""); code(err) != "port_in_use" || !strings.Contains(err.Error(), "another process") {
		t.Fatalf("unknown owner: %v", err)
	}
}

func ssKey(t *testing.T) string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// listenerConfig is a multi-user and a single-key Shadowsocks 2022 listener
// managed over SSM, with a rule per route tag.
func listenerConfig(t *testing.T, ssm, multi, single int) []byte {
	return []byte(fmt.Sprintf(`{"log":{"level":"warn"},
"inbounds":[
 {"type":"shadowsocks","tag":"listener-1","listen":"127.0.0.1","listen_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q,"managed":true},
 {"type":"shadowsocks","tag":"listener-2","listen":"127.0.0.1","listen_port":%d,"network":"tcp","method":"2022-blake3-aes-128-gcm","managed":true,"single_key":true}],
"outbounds":[{"type":"direct","tag":"exit-r1"},{"type":"direct","tag":"exit-r2"}],
"services":[{"type":"ssm-api","tag":"ssm","listen":"127.0.0.1","listen_port":%d,"servers":{"/listener-1":"listener-1","/listener-2":"listener-2"}}],
"route":{"rules":[{"inbound":["ingress-r1"],"action":"route","outbound":"exit-r1"},
 {"inbound":["ingress-r2","ingress-r3"],"action":"route","outbound":"exit-r2"},
 {"network":["tcp","udp"],"action":"reject"}]}}`, multi, ssKey(t), single, ssm))
}

func ssmUsers(t *testing.T, s SSM) map[string]string {
	t.Helper()
	us, err := s.Users(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, u := range us {
		out[u.Username] = u.RouteTag
	}
	return out
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// On a shared listener the Agent adds a user per device and route with the
// route's tag, leaves out users of routes the listener doesn't have, and
// adds and removes them one route at a time; a single-key listener changes
// device by removing the old one first. Needs a Chantey with route tags.
func TestDriverSharedListener(t *testing.T) {
	d, v := testDriver(t)
	if strings.Contains(v, "chantey.1") || !strings.Contains(v, "chantey") {
		t.Skipf("%s takes no route tags", v)
	}
	ctx := context.Background()
	ssm, multi, single := freePort(t), freePort(t), freePort(t)
	cfg := listenerConfig(t, ssm, multi, single)
	k1, k2, k3, k4 := ssKey(t), ssKey(t), ssKey(t), ssKey(t)
	rel := release(1, v, cfg)
	rel.ManagedInbounds = []ManagedInbound{
		{InboundTag: "listener-1", SSMPath: "/listener-1", SSMPort: uint32(ssm), Ingress: true,
			Routes: map[string]string{"r1": "ingress-r1", "r2": "ingress-r2"},
			Users:  map[string]string{"dev@r1": k1, "dev@r2": k2, "lost@r9": k3}},
		{InboundTag: "listener-2", SSMPath: "/listener-2", SSMPort: uint32(ssm), Ingress: true, SingleKey: true,
			Routes: map[string]string{"r3": "ingress-r3"}, Users: map[string]string{"dev@r3": k4}},
	}
	deploy(t, d, rel, cfg)
	l1, l2 := SSM{Port: uint32(ssm), Path: "/listener-1"}, SSM{Port: uint32(ssm), Path: "/listener-2"}
	if got := ssmUsers(t, l1); len(got) != 2 || got["dev@r1"] != "ingress-r1" || got["dev@r2"] != "ingress-r2" {
		t.Fatalf("listener users %v", got)
	}
	if got := ssmUsers(t, l2); len(got) != 1 || got["dev@r3"] != "ingress-r3" {
		t.Fatalf("single-key users %v", got)
	}

	// One route at a time.
	add := UserChange{Name: "new", Key: func(string) string { return k3 },
		Listeners: []ListenerUser{{ListenerTag: "listener-1", RouteInstanceID: "r2", Credential: k3}}}
	if err := d.SetUser(ctx, add); err != nil {
		t.Fatal(err)
	}
	if got := ssmUsers(t, l1); got["new@r2"] != "ingress-r2" || len(got) != 3 {
		t.Fatalf("after adding a route %v", got)
	}
	if err := d.SetUser(ctx, UserChange{Name: "dev", Listeners: []ListenerUser{{ListenerTag: "listener-1", RouteInstanceID: "r1"}}, Remove: true}); err != nil {
		t.Fatal(err)
	}
	if got := keys(ssmUsers(t, l1)); !slices.Equal(got, []string{"dev@r2", "new@r2"}) {
		t.Fatalf("after removing one route %v", got)
	}
	// The single-key listener changes device.
	if err := d.SetUser(ctx, UserChange{Name: "dev", Listeners: []ListenerUser{{ListenerTag: "listener-2", RouteInstanceID: "r3"}}, Remove: true}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetUser(ctx, UserChange{Name: "new", Listeners: []ListenerUser{{ListenerTag: "listener-2", RouteInstanceID: "r3", Credential: k1}}}); err != nil {
		t.Fatal(err)
	}
	if got := keys(ssmUsers(t, l2)); !slices.Equal(got, []string{"new@r3"}) {
		t.Fatalf("single-key after a change of device %v", got)
	}
	// A second device on a single-key listener is the engine's to refuse.
	if err := d.SetUser(ctx, UserChange{Name: "dev", Listeners: []ListenerUser{{ListenerTag: "listener-2", RouteInstanceID: "r3", Credential: k2}}}); err == nil {
		t.Fatal("a second device on a single-key listener was accepted")
	}
	// Removed everywhere, without naming routes.
	if err := d.SetUser(ctx, UserChange{Name: "new", Remove: true}); err != nil {
		t.Fatal(err)
	}
	if got := keys(ssmUsers(t, l1)); !slices.Equal(got, []string{"dev@r2"}) {
		t.Fatalf("after removing a device everywhere %v", got)
	}
	// After a restart the users come back with their tags.
	if err := d.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ssmUsers(t, l1); len(got) != 1 || got["dev@r2"] != "ingress-r2" {
		t.Fatalf("after a restart %v", got)
	}
}

func TestProbePort(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	svc := portowner.Owner{PID: 812, Comm: "sing-box", Unit: "sing-box.service"}
	port, _ := holdPort(t, svc)
	free, engine, holders := d.ProbePort("tcp", "127.0.0.1", port)
	if free || engine || !slices.Equal(holders, []portowner.Owner{svc}) {
		t.Fatalf("held port: free %v engine %v holders %v", free, engine, holders)
	}
	// The same number over UDP is another port.
	if free, _, _ := d.ProbePort("udp", "127.0.0.1", port); !free {
		t.Fatal("UDP counted as held")
	}
	if free, engine, _ := d.ProbePort("tcp", "", freePort(t)); !free || engine {
		t.Fatal("a free port is not free")
	}
}
