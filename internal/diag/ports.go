// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/packet-boats/catboat-agent/diagnose"
	"github.com/packet-boats/catboat-agent/internal/portowner"
)

// socket is a listening TCP socket or a bound UDP one from /proc/net.
type socket struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
	inode uint64
}

// sockets reads /proc/net/{tcp,tcp6,udp,udp6}: TCP sockets in LISTEN, UDP
// sockets with no peer.
func (o Options) sockets() []socket {
	var out []socket
	for _, f := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := os.ReadFile(o.proc("net", f))
		if err != nil {
			continue
		}
		proto := strings.TrimSuffix(f, "6")
		for _, l := range strings.Split(string(b), "\n")[1:] {
			fs := strings.Fields(l)
			if len(fs) < 10 {
				continue
			}
			if proto == "tcp" && fs[3] != "0A" {
				continue
			}
			if proto == "udp" && !strings.HasSuffix(fs[2], ":0000") {
				continue
			}
			_, port, ok := strings.Cut(fs[1], ":")
			if !ok {
				continue
			}
			p, err1 := strconv.ParseUint(port, 16, 16)
			inode, err2 := strconv.ParseUint(fs[9], 10, 64)
			if err1 != nil || err2 != nil {
				continue
			}
			out = append(out, socket{Proto: proto, Port: int(p), inode: inode})
		}
	}
	return out
}

// owners maps socket inodes to the processes that hold them, from
// /proc/<pid>/fd. Reading other processes' descriptors needs root.
func (o Options) owners() map[uint64]int {
	out := map[uint64]int{}
	procs, _ := os.ReadDir(o.proc())
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		fds, _ := os.ReadDir(o.proc(p.Name(), "fd"))
		for _, fd := range fds {
			t, err := os.Readlink(filepath.Join(o.proc(p.Name(), "fd"), fd.Name()))
			if err != nil {
				continue
			}
			if v, ok := strings.CutPrefix(t, "socket:["); ok {
				if inode, err := strconv.ParseUint(strings.TrimSuffix(v, "]"), 10, 64); err == nil {
					out[inode] = pid
				}
			}
		}
	}
	return out
}

func (o Options) comm(pid int) string {
	b, _ := os.ReadFile(o.proc(strconv.Itoa(pid), "comm"))
	return strings.TrimSpace(string(b))
}

// agentPID is the running Agent's process: catboat-agent, other than this
// one.
func (o Options) agentPID() int {
	self := os.Getpid()
	procs, _ := os.ReadDir(o.proc())
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil || pid == self {
			continue
		}
		if o.comm(pid) != "catboat-agent" {
			continue
		}
		// diagnose and other commands run as catboat-agent too.
		if b, err := os.ReadFile(o.proc(p.Name(), "cmdline")); err == nil {
			args := strings.Split(string(b), "\x00")
			if len(args) > 1 && args[1] == "run" {
				return pid
			}
		}
	}
	return 0
}

// latency is the latency responder of the running Agent: the ports it
// listens on.
func (o Options) latency(context.Context) diagnose.Outcome {
	pid := o.agentPID()
	if pid == 0 {
		return diagnose.Unknownf("agent_not_running", "no catboat-agent run process")
	}
	own := o.owners()
	var held []socket
	for _, s := range o.sockets() {
		if own[s.inode] == pid {
			held = append(held, s)
		}
	}
	if len(held) == 0 {
		return diagnose.Unknownf("not_listening", "the Agent listens on no port: latency checks are off, or the listener failed (the Agent's log says which)")
	}
	return diagnose.OK(map[string]any{"agent_pid": pid, "listening": held})
}

// configPorts are the ports the current configuration listens on, by
// inbound or service tag.
func (o Options) configPorts() (map[int][]string, error) {
	dir, err := filepath.EvalSymlinks(o.path("current"))
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, err
	}
	var c struct {
		Inbounds []struct {
			Tag  string `json:"tag"`
			Port int    `json:"listen_port"`
		} `json:"inbounds"`
		Services []struct {
			Tag  string `json:"tag"`
			Port int    `json:"listen_port"`
		} `json:"services"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	out := map[int][]string{}
	for _, in := range append(c.Inbounds, c.Services...) {
		if in.Port > 0 {
			out[in.Port] = append(out[in.Port], in.Tag)
		}
	}
	return out, nil
}

// ports finds the configuration's ports held by another process than the
// engine.
func (o Options) ports(context.Context) diagnose.Outcome {
	want, err := o.configPorts()
	if os.IsNotExist(err) {
		return diagnose.Outcome{Status: diagnose.Skipped, Code: "no_configuration"}
	}
	if err != nil {
		return diagnose.Fail("configuration_unreadable", err)
	}
	enginePID, _ := o.enginePID()
	own := o.owners()
	type conflict struct {
		Port    int      `json:"port"`
		Proto   string   `json:"proto"`
		Process string   `json:"process"`
		PID     int      `json:"pid"`
		Unit    string   `json:"unit,omitempty"` // the system service holding it, which a deployment may take over
		Tags    []string `json:"tags"`
	}
	var conflicts []conflict
	var free []int
	held := map[int]bool{}
	for _, s := range o.sockets() {
		tags, ok := want[s.Port]
		if !ok {
			continue
		}
		held[s.Port] = true
		pid := own[s.inode]
		if pid == 0 || pid == enginePID {
			continue
		}
		c := conflict{Port: s.Port, Proto: s.Proto, Process: o.comm(pid), PID: pid, Unit: portowner.Table{Root: o.Proc}.Unit(pid), Tags: tags}
		if !slices.ContainsFunc(conflicts, func(x conflict) bool { return x.Port == c.Port && x.Proto == c.Proto && x.PID == c.PID }) {
			conflicts = append(conflicts, c)
		}
	}
	for p := range want {
		if !held[p] {
			free = append(free, p)
		}
	}
	slices.Sort(free)
	d := map[string]any{"configured_ports": len(want), "not_listening": free, "conflicts": conflicts}
	if len(conflicts) > 0 {
		return diagnose.Outcome{Status: diagnose.Failure, Code: "port_conflict", Detail: d}
	}
	return diagnose.OK(d)
}
