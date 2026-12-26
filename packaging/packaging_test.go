// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package packaging

import (
	"strings"
	"testing"
)

func TestFiles(t *testing.T) {
	for name, f := range map[string]struct{ text, want string }{
		"systemd unit":     {SystemdUnit, "ExecStart=/usr/local/bin/catboat-agent run"},
		"systemd env file": {SystemdUnit, "EnvironmentFile=-/etc/catboat/agent.env"},
		"OpenRC source":    {OpenRCService, "--source-address $CATBOAT_AGENT_SOURCE_ADDRESS"},
		"OpenRC service":   {OpenRCService, "#!/sbin/openrc-run"},
		"OpenRC logrotate": {OpenRCLogrotate, "/var/log/catboat-agent.log"},
	} {
		if !strings.Contains(f.text, f.want) {
			t.Errorf("%s does not contain %q", name, f.want)
		}
	}
}

// The heartbeat's readings come from /proc: its pressure, connection
// tracking and the engine's open files, which belong to another user. The
// unit must leave them readable.
func TestUnitLeavesProcReadable(t *testing.T) {
	for _, line := range strings.Split(SystemdUnit, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "ProtectProc", "ProcSubset", "PrivateUsers", "User", "DynamicUser", "CapabilityBoundingSet":
			t.Errorf("%s=%s keeps the Agent from reading other processes in /proc", k, v)
		}
	}
}
