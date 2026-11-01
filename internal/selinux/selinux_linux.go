// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package selinux

import (
	"os"
	"syscall"
)

// LabelProgram gives path the SELinux type of programs when SELinux is on.
func LabelProgram(path string) error {
	if _, err := os.Stat("/sys/fs/selinux/enforce"); err != nil {
		return nil // SELinux is off
	}
	buf := make([]byte, 256)
	n, err := syscall.Getxattr(path, "security.selinux", buf)
	if err != nil {
		return err
	}
	label, changed, err := WithType(string(buf[:n]), ProgramType)
	if err != nil || !changed {
		return err
	}
	return syscall.Setxattr(path, "security.selinux", []byte(label), 0)
}
