// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package sysstat

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const meminfo = `MemTotal:        2014464 kB
MemFree:          120000 kB
MemAvailable:    1007232 kB
Buffers:           20000 kB
SwapTotal:        524288 kB
SwapFree:         262144 kB
HugePages_Total:       0
`

func near(a *float32, want float64) bool {
	return a != nil && math.Abs(float64(*a)-want) < 0.01
}

func TestRead(t *testing.T) {
	proc := t.TempDir()
	// user nice system idle iowait irq softirq steal guest guest_nice
	write(t, proc, "stat", "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 50 0 50 350 50 0 0 0 0 0\ncpu1 50 0 50 350 50 0 0 0 0 0\nintr 1 2 3\n")
	write(t, proc, "loadavg", "0.42 0.30 0.20 1/123 4567\n")
	write(t, proc, "meminfo", meminfo)
	write(t, proc, "uptime", "86400.55 170000.10\n")
	write(t, proc, "4242/status", "Name:\tchantey\nVmPeak:\t  90000 kB\nVmRSS:\t   51200 kB\n")
	r := &Reader{Proc: proc}
	dir := t.TempDir()

	s := r.Read(dir, 4242)
	if s.CpuCores != 2 {
		t.Errorf("cores %d", s.CpuCores)
	}
	if s.CpuBusyPercent != nil || s.CpuStealPercent != nil {
		t.Errorf("busy on the first reading: %v %v", s.CpuBusyPercent, s.CpuStealPercent)
	}
	if !near(s.Load1, 0.42) {
		t.Errorf("load %v", s.Load1)
	}
	if s.MemoryTotalBytes != 2014464<<10 || s.MemoryAvailableBytes != 1007232<<10 || s.SwapTotalBytes != 512<<20 || s.SwapFreeBytes != 256<<20 {
		t.Errorf("memory %+v", s)
	}
	if s.UptimeSeconds != 86400 || s.EngineRssBytes != 50<<20 {
		t.Errorf("uptime %d rss %d", s.UptimeSeconds, s.EngineRssBytes)
	}
	if s.DiskPath != dir || s.DiskTotalBytes == 0 || s.DiskAvailableBytes > s.DiskTotalBytes {
		t.Errorf("disk %q %d %d", s.DiskPath, s.DiskTotalBytes, s.DiskAvailableBytes)
	}

	// 1000 more ticks: 300 user, 100 system, 500 idle, 50 iowait, 50 steal.
	write(t, proc, "stat", "cpu  400 0 200 1200 150 0 0 50 0 0\ncpu0 1 0 0 0 0 0 0 0 0 0\ncpu1 1 0 0 0 0 0 0 0 0 0\n")
	s = r.Read(dir, 0)
	if !near(s.CpuBusyPercent, 45) || !near(s.CpuStealPercent, 5) {
		t.Errorf("busy %v steal %v, want 45 and 5", deref(s.CpuBusyPercent), deref(s.CpuStealPercent))
	}
	if s.EngineRssBytes != 0 {
		t.Errorf("rss with no engine: %d", s.EngineRssBytes)
	}

	// Counters that went back (a fixture swap, a container restart) give no
	// share rather than a negative one.
	write(t, proc, "stat", "cpu  1 0 1 1 0 0 0 0 0 0\n")
	if s = r.Read("", 0); s.CpuBusyPercent != nil {
		t.Errorf("busy after the counters went back: %v", *s.CpuBusyPercent)
	}
	if s.DiskPath != "" || s.DiskTotalBytes != 0 {
		t.Errorf("disk with no directory: %+v", s)
	}
}

func TestReadNothing(t *testing.T) {
	s := (&Reader{Proc: filepath.Join(t.TempDir(), "missing")}).Read(filepath.Join(t.TempDir(), "missing"), 1)
	if s.CpuCores != 0 || s.CpuBusyPercent != nil || s.Load1 != nil || s.MemoryTotalBytes != 0 || s.DiskTotalBytes != 0 || s.UptimeSeconds != 0 {
		t.Errorf("figures from nothing: %+v", s)
	}
}

func TestParseStat(t *testing.T) {
	for _, c := range []struct {
		in string
		ok bool
	}{
		{"cpu  1 2 3 4\n", true}, // old kernels: four fields
		{"cpu  1 2 3\n", false},  // too few
		{"cpu  1 x 3 4 5\n", false},
		{"intr 1 2\n", false},
	} {
		if _, _, ok := parseStat([]byte(c.in)); ok != c.ok {
			t.Errorf("%q: ok %v", c.in, ok)
		}
	}
}

func deref(p *float32) float32 {
	if p == nil {
		return -1
	}
	return *p
}
