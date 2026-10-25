// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestUnitFromCgroup(t *testing.T) {
	for _, c := range []struct{ cgroup, want string }{
		{"0::/system.slice/catboat-agent.service\n", "catboat-agent.service"},
		{"0::/system.slice/catboat-agent-2.service\n", "catboat-agent-2.service"},
		{"12:pids:/system.slice/catboat-agent.service\n1:name=systemd:/system.slice/catboat-agent.service\n0::/\n", "catboat-agent.service"},
		{"0::/user.slice/user-1000.slice/session-3.scope\n", ""},
		{"0::/\n", ""},
		{"", ""},
	} {
		if got := unitFromCgroup(c.cgroup); got != c.want {
			t.Errorf("unitFromCgroup(%q) = %q, want %q", c.cgroup, got, c.want)
		}
	}
}
