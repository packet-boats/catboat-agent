// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"os"
	"syscall"
)

// labelProgram gives path the SELinux type of programs when SELinux is on,
// so that systemd starts the engine unit from it: the engine is installed
// under the state directory, where files get the type of state (var_lib_t),
// and systemd may not run those. It runs before each start, as a restorecon
// of the state directory would set the type back.
func labelProgram(path string) error {
	if _, err := os.Stat("/sys/fs/selinux/enforce"); err != nil {
		return nil // SELinux is off
	}
	buf := make([]byte, 256)
	n, err := syscall.Getxattr(path, "security.selinux", buf)
	if err != nil {
		return err
	}
	label, changed, err := withType(string(buf[:n]), programType)
	if err != nil || !changed {
		return err
	}
	return syscall.Setxattr(path, "security.selinux", []byte(label), 0)
}
