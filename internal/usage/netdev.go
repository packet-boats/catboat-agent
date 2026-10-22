// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/packet-boats/catboat-agent/internal/clock"
)

// hop_interface meters read the kernel's interface counters (L3 bytes,
// design 7.1). They are cost and capacity figures and never enter quotas.

type ifCounters struct {
	name   string
	rx, tx int64
}

func readNetDev() ([]ifCounters, error) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []ifCounters
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fs := strings.Fields(rest)
		if len(fs) < 16 {
			continue
		}
		rx, _ := strconv.ParseInt(fs[0], 10, 64)
		tx, _ := strconv.ParseInt(fs[8], 10, 64)
		out = append(out, ifCounters{strings.TrimSpace(name), rx, tx})
	}
	return out, sc.Err()
}

func bootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

func ifIndex(name string) string {
	b, err := os.ReadFile("/sys/class/net/" + name + "/ifindex")
	if err != nil {
		return "0"
	}
	return strings.TrimSpace(string(b))
}

func (s *Service) wantInterface(name string) bool {
	if len(s.Interfaces) == 0 {
		return name != "lo"
	}
	for _, n := range s.Interfaces {
		if n == name {
			return true
		}
	}
	return false
}

// pollInterfaces files one reading per metered interface. The counters
// start again at boot or when an interface is recreated, so the source
// instance is the boot ID and the interface index.
func (s *Service) pollInterfaces(boundary bool) {
	ifs, err := readNetDev()
	if err != nil {
		return
	}
	boot := bootID()
	at := clock.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range ifs {
		if !s.wantInterface(c.name) {
			continue
		}
		key := "hop/" + c.name
		inst := fmt.Sprintf("%s:%s", boot, ifIndex(c.name))
		src := s.st.Sources[key]
		if src == nil || src.Instance != inst || c.rx < src.Up || c.tx < src.Down {
			src = &source{Instance: inst}
			s.st.Sources[key] = src
		}
		if c.rx == src.Up && c.tx == src.Down && src.Seq > 0 {
			continue
		}
		src.Up, src.Down = c.rx, c.tx
		src.Seq++
		s.st.Queue = append(s.st.Queue, snapshot{MeterID: key, Class: "hop_interface", Interface: c.name,
			Kind: "proc-net-dev", Instance: inst, Seq: src.Seq, At: at, Up: c.rx, Down: c.tx, Boundary: boundary})
	}
	s.compact()
}
