// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package sysstat reads how busy the Host is for the heartbeat's HostSystem:
// CPU, load, memory and swap, the file system that holds the Agent's state,
// uptime and the engine's resident memory. Everything comes
// from /proc and statfs. A value that can't be read is left out, so the
// control plane shows it as unknown rather than as zero.
package sysstat

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
)

// Reader keeps the CPU counters of the previous reading, since busy time is
// a share of the time between two readings.
type Reader struct {
	// Proc is where procfs is mounted; empty means /proc. Tests point it
	// at a directory of fixtures.
	Proc string

	mu   sync.Mutex
	prev *cpuTimes
}

type cpuTimes struct {
	total, idle, steal uint64
}

// Read returns the Host's figures now. stateDir is the directory whose file
// system is reported; enginePID is the engine's process, or 0.
func (r *Reader) Read(stateDir string, enginePID int) *agentv1.HostSystem {
	s := &agentv1.HostSystem{}
	if b, err := os.ReadFile(r.path("stat")); err == nil {
		cur, cores, ok := parseStat(b)
		s.CpuCores = uint32(cores)
		if ok {
			r.mu.Lock()
			if p := r.prev; p != nil && cur.total > p.total {
				span := float64(cur.total - p.total)
				busy := float32(100 * (span - float64(cur.idle-p.idle)) / span)
				steal := float32(100 * float64(cur.steal-p.steal) / span)
				s.CpuBusyPercent, s.CpuStealPercent = &busy, &steal
			}
			r.prev = &cur
			r.mu.Unlock()
		}
	}
	if b, err := os.ReadFile(r.path("loadavg")); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 32); err == nil {
				l := float32(v)
				s.Load1 = &l
			}
		}
	}
	if b, err := os.ReadFile(r.path("meminfo")); err == nil {
		m := parseKB(b)
		s.MemoryTotalBytes, s.MemoryAvailableBytes = m["MemTotal"], m["MemAvailable"]
		s.SwapTotalBytes, s.SwapFreeBytes = m["SwapTotal"], m["SwapFree"]
	}
	if b, err := os.ReadFile(r.path("uptime")); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil && v > 0 {
				s.UptimeSeconds = uint64(v)
			}
		}
	}
	if enginePID > 0 {
		if b, err := os.ReadFile(r.path(strconv.Itoa(enginePID), "status")); err == nil {
			s.EngineRssBytes = parseKB(b)["VmRSS"]
		}
	}
	if stateDir != "" {
		if total, avail, ok := diskSpace(stateDir); ok {
			s.DiskPath, s.DiskTotalBytes, s.DiskAvailableBytes = stateDir, total, avail
		}
	}
	return s
}

func (r *Reader) path(elem ...string) string {
	root := r.Proc
	if root == "" {
		root = "/proc"
	}
	return filepath.Join(append([]string{root}, elem...)...)
}

// parseStat reads the first line of /proc/stat (all CPUs, in clock ticks)
// and counts the cpuN lines. Idle time includes iowait; steal is busy time
// from the guest's point of view, so it is counted in busy too and reported
// on its own. guest and guest_nice are already in user and nice.
func parseStat(b []byte) (t cpuTimes, cores int, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		if f[0] != "cpu" {
			cores++
			continue
		}
		var v [8]uint64 // user nice system idle iowait irq softirq steal
		n := 0
		for i := 1; i < len(f) && n < len(v); i++ {
			x, err := strconv.ParseUint(f[i], 10, 64)
			if err != nil {
				return cpuTimes{}, 0, false
			}
			v[n] = x
			n++
		}
		if n < 4 {
			return cpuTimes{}, 0, false
		}
		for _, x := range v[:n] {
			t.total += x
		}
		t.idle = v[3] + v[4]
		t.steal = v[7]
		ok = true
	}
	return t, cores, ok
}

// parseKB reads "Name: 123 kB" lines, such as /proc/meminfo and
// /proc/<pid>/status, into bytes.
func parseKB(b []byte) map[string]uint64 {
	out := map[string]uint64{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) != 2 || f[1] != "kB" {
			continue
		}
		if x, err := strconv.ParseUint(f[0], 10, 64); err == nil {
			out[k] = x << 10
		}
	}
	return out
}

// Free is the space left for users other than root on the file system that
// holds dir, when it can be read.
func Free(dir string) (uint64, bool) {
	_, avail, ok := diskSpace(dir)
	return avail, ok
}
