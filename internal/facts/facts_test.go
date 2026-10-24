// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package facts

import "testing"

func TestOSRelease(t *testing.T) {
	for _, c := range []struct{ in, id, version string }{
		{"NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.24.3\nPRETTY_NAME=\"Alpine Linux v3.24\"\n", "alpine", "3.24.3"},
		{"PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nVERSION_ID=\"12\"\nID=debian\n", "debian", "12"},
		{"ID='almalinux'\nVERSION_ID='9.6'\nID_LIKE=\"rhel centos fedora\"\n", "almalinux", "9.6"},
		{"# a comment\n\nID=arch\n", "arch", ""},
	} {
		id, v := osRelease(c.in)
		if id != c.id || v != c.version {
			t.Errorf("got %q %q, want %q %q from:\n%s", id, v, c.id, c.version, c.in)
		}
	}
}
