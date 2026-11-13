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
	"github.com/packet-boats/catboat-agent/internal/virt"
)

// Engine modes, as HostFacts.engine_mode reports them.
const (
	EngineSystemdUnit  = "systemd_unit"
	EngineChildProcess = "child_process"
)

// Collect returns the Host's facts. engineMode is empty before the Agent has
// started the engine.
func Collect(agentVersion, sourceAddress, engineMode string) *agentv1.HostFacts {
	hostname, _ := os.Hostname()
	f := &agentv1.HostFacts{
		Hostname:      hostname,
		Os:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		AgentVersion:  agentVersion,
		SourceAddress: sourceAddress,
		InitSystem:    InitSystem(),
		EngineMode:    engineMode,
		// What it runs in does not change while the Agent runs.
		Virtualization: virt.Detect(),
	}
	f.Distro, f.DistroVersion = Distro()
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

// InitSystem is the init system that runs the Host: "systemd" or "openrc",
// each by the directory it keeps under /run, or empty.
func InitSystem() string {
	for _, c := range []struct{ name, dir string }{{"systemd", "/run/systemd/system"}, {"openrc", "/run/openrc"}} {
		if fi, err := os.Stat(c.dir); err == nil && fi.IsDir() {
			return c.name
		}
	}
	return ""
}

// Distro returns ID and VERSION_ID from /etc/os-release, or from
// /usr/lib/os-release where there is none.
func Distro() (id, version string) {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		if b, err = os.ReadFile("/usr/lib/os-release"); err != nil {
			return "", ""
		}
	}
	return osRelease(string(b))
}

func osRelease(s string) (id, version string) {
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		}
	}
	return id, version
}
