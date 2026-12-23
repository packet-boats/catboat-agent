// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package portowner finds the processes that hold a port, and the systemd
// service each runs in, from /proc. Reading other processes' descriptors
// needs root, as the Agent runs.
package portowner

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Owner is a process that holds a port.
type Owner struct {
	PID  int
	Comm string
	// Unit is the system service the process runs in, such as
	// "sing-box.service"; empty for a process outside one, such as a
	// container's, a scope's or a user service's.
	Unit string
}

// String is the owner as error details give it: "sing-box pid 812 unit
// sing-box.service".
func (o Owner) String() string {
	s := fmt.Sprintf("%s pid %d", o.Comm, o.PID)
	if o.Unit != "" {
		s += " unit " + o.Unit
	}
	return s
}

// Table reads /proc under Root, "/proc" when empty.
type Table struct {
	Root string
}

func (t Table) path(elem ...string) string {
	root := t.Root
	if root == "" {
		root = "/proc"
	}
	return filepath.Join(append([]string{root}, elem...)...)
}

// Holders are the processes holding port: listening on it for "tcp", bound
// to it with no peer for "udp", on any address. Several processes can share
// a port with SO_REUSEPORT.
func (t Table) Holders(proto string, port int) []Owner {
	inodes := t.inodes(proto, port)
	if len(inodes) == 0 {
		return nil
	}
	var out []Owner
	seen := map[int]bool{}
	procs, _ := os.ReadDir(t.path())
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil || seen[pid] {
			continue
		}
		fds, _ := os.ReadDir(t.path(p.Name(), "fd"))
		for _, fd := range fds {
			target, err := os.Readlink(t.path(p.Name(), "fd", fd.Name()))
			if err != nil {
				continue
			}
			v, ok := strings.CutPrefix(target, "socket:[")
			if !ok {
				continue
			}
			inode, err := strconv.ParseUint(strings.TrimSuffix(v, "]"), 10, 64)
			if err != nil || !inodes[inode] {
				continue
			}
			seen[pid] = true
			out = append(out, Owner{PID: pid, Comm: t.comm(pid), Unit: t.Unit(pid)})
			break
		}
	}
	return out
}

// inodes are the sockets on port, from /proc/net/<proto>{,6}.
func (t Table) inodes(proto string, port int) map[uint64]bool {
	out := map[uint64]bool{}
	for _, f := range []string{proto, proto + "6"} {
		b, err := os.ReadFile(t.path("net", f))
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n")[1:] {
			fs := strings.Fields(l)
			if len(fs) < 10 {
				continue
			}
			// TCP in LISTEN; UDP with no remote port.
			if proto == "tcp" && fs[3] != "0A" || proto == "udp" && !strings.HasSuffix(fs[2], ":0000") {
				continue
			}
			_, hex, ok := strings.Cut(fs[1], ":")
			if !ok {
				continue
			}
			p, err1 := strconv.ParseUint(hex, 16, 16)
			inode, err2 := strconv.ParseUint(fs[9], 10, 64)
			if err1 != nil || err2 != nil || int(p) != port || inode == 0 {
				continue
			}
			out[inode] = true
		}
	}
	return out
}

func (t Table) comm(pid int) string {
	b, _ := os.ReadFile(t.path(strconv.Itoa(pid), "comm"))
	return strings.TrimSpace(string(b))
}

// Unit is the system service pid runs in, from its cgroup: the last
// ".service" in the path under system.slice, or empty. Processes of user
// services (under user@<uid>.service) and of containers and scopes have
// none.
func (t Table) Unit(pid int) string {
	b, err := os.ReadFile(t.path(strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return ""
	}
	var path string
	for _, l := range strings.Split(string(b), "\n") {
		// cgroup v2: "0::/system.slice/x.service"; v1: "1:name=systemd:/...".
		fs := strings.SplitN(l, ":", 3)
		if len(fs) != 3 {
			continue
		}
		if fs[0] == "0" && fs[1] == "" || fs[1] == "name=systemd" {
			path = fs[2]
			if fs[0] == "0" {
				break
			}
		}
	}
	return UnitOfCgroup(path)
}

// UnitOfCgroup is Unit for a cgroup path.
func UnitOfCgroup(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 || parts[0] != "system.slice" {
		return ""
	}
	unit := ""
	for _, p := range parts[1:] {
		switch {
		case strings.HasSuffix(p, ".service"):
			unit = p
		case strings.HasSuffix(p, ".slice"):
		default:
			// A sub-cgroup of the service, such as the one systemd's
			// Delegate= gives containers.
			if unit == "" {
				return ""
			}
		}
	}
	return unit
}

// ValidUnit says whether name is a plain service name the Agent may stop:
// letters, digits and ":_.@-", ending in ".service", and not one of
// Catboat's own.
func ValidUnit(name string) bool {
	base, ok := strings.CutSuffix(name, ".service")
	if !ok || base == "" || len(name) > 256 {
		return false
	}
	for _, r := range base {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(":_.@-", r)) {
			return false
		}
	}
	return base != "catboat-agent" && !strings.HasPrefix(base, "chantey@") && !strings.HasPrefix(base, "catboat")
}
