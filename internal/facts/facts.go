// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package facts collects the Host facts the Agent reports.
package facts

import (
	"net"
	"os"
	"runtime"
	"strings"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
)

func Collect(agentVersion, sourceAddress string) *agentv1.HostFacts {
	hostname, _ := os.Hostname()
	f := &agentv1.HostFacts{
		Hostname:      hostname,
		Os:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		AgentVersion:  agentVersion,
		SourceAddress: sourceAddress,
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		f.Kernel = strings.TrimSpace(string(b))
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() {
			continue
		}
		f.Addresses = append(f.Addresses, ipn.IP.String())
	}
	return f
}
