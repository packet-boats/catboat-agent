// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package portowner

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

// FakeProc writes a /proc with the given sockets and processes, for tests
// here and in the engine driver.
type FakeProc struct {
	Root string
}

func NewFakeProc(t *testing.T) FakeProc {
	t.Helper()
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "net"), 0o755)
	for _, f := range []string{"tcp", "tcp6", "udp", "udp6"} {
		os.WriteFile(filepath.Join(root, "net", f), []byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"), 0o644)
	}
	return FakeProc{Root: root}
}

// Socket adds a socket: a listening TCP one or an unconnected UDP one.
func (p FakeProc) Socket(t *testing.T, file string, port int, inode uint64) {
	t.Helper()
	st, rem := "0A", "00000000:0000"
	if file == "udp" || file == "udp6" {
		st = "07"
	}
	line := "   0: 00000000:" + hex4(port) + " " + rem + " " + st + " 00000000:00000000 00:00000000 00000000     0        0 " + strconv.FormatUint(inode, 10) + " 1 0000000000000000 100 0 0 10 0\n"
	f, err := os.OpenFile(filepath.Join(p.Root, "net", file), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(line)
}

// Process adds a process holding the socket inodes, in cgroup.
func (p FakeProc) Process(t *testing.T, pid int, comm, cgroup string, inodes ...uint64) {
	t.Helper()
	dir := filepath.Join(p.Root, strconv.Itoa(pid))
	os.MkdirAll(filepath.Join(dir, "fd"), 0o755)
	os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "cgroup"), []byte(cgroup), 0o644)
	for i, inode := range inodes {
		if err := os.Symlink("socket:["+strconv.FormatUint(inode, 10)+"]", filepath.Join(dir, "fd", strconv.Itoa(3+i))); err != nil {
			t.Fatal(err)
		}
	}
}

func hex4(port int) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{digits[port>>12&15], digits[port>>8&15], digits[port>>4&15], digits[port&15]})
}

func TestHolders(t *testing.T) {
	p := NewFakeProc(t)
	p.Socket(t, "tcp", 443, 1001)
	p.Socket(t, "tcp6", 443, 1002)
	p.Socket(t, "udp", 443, 1003)
	p.Socket(t, "tcp", 8443, 1004)
	p.Process(t, 812, "sing-box", "0::/system.slice/sing-box.service\n", 1001, 1002, 1003)
	p.Process(t, 900, "nginx", "12:pids:/\n1:name=systemd:/system.slice/nginx.service\n0::/system.slice/nginx.service\n", 1004)
	p.Process(t, 901, "other", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n")
	tab := Table{Root: p.Root}

	got := tab.Holders("tcp", 443)
	if len(got) != 1 || got[0] != (Owner{PID: 812, Comm: "sing-box", Unit: "sing-box.service"}) {
		t.Fatalf("tcp 443: %+v", got)
	}
	if got[0].String() != "sing-box pid 812 unit sing-box.service" {
		t.Fatalf("string %q", got[0].String())
	}
	if got := tab.Holders("udp", 443); len(got) != 1 || got[0].PID != 812 {
		t.Fatalf("udp 443: %+v", got)
	}
	if got := tab.Holders("tcp", 8443); len(got) != 1 || got[0].Unit != "nginx.service" {
		t.Fatalf("tcp 8443: %+v", got)
	}
	if got := tab.Holders("udp", 8443); len(got) != 0 {
		t.Fatalf("udp 8443: %+v", got)
	}
	if u := tab.Unit(901); u != "" {
		t.Fatalf("user service as unit %q", u)
	}
}

func TestUnitOfCgroup(t *testing.T) {
	for path, want := range map[string]string{
		"/system.slice/sing-box.service":                    "sing-box.service",
		"/system.slice/system-xray.slice/xray@a.service":    "xray@a.service",
		"/system.slice/sing-box.service/payload":            "sing-box.service",
		"/system.slice/docker-0123abcd.scope":               "",
		"/docker/0123abcd":                                  "",
		"/user.slice/user-1000.slice/user@1000.service/x":   "",
		"/system.slice":                                     "",
		"/":                                                 "",
		"/system.slice/containerd.service/kubepods/burst/x": "containerd.service",
	} {
		if got := UnitOfCgroup(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

func TestValidUnit(t *testing.T) {
	var ok []string
	for _, u := range []string{"sing-box.service", "xray@main.service", "hysteria-server.service", "a:b_c.service",
		"sing-box", ".service", "catboat-agent.service", "chantey@3f2a9c1e.service", "catboat.service",
		"x.service; reboot", "../x.service", "nginx.socket"} {
		if ValidUnit(u) {
			ok = append(ok, u)
		}
	}
	if !slices.Equal(ok, []string{"sing-box.service", "xray@main.service", "hysteria-server.service", "a:b_c.service"}) {
		t.Fatalf("valid: %v", ok)
	}
}
