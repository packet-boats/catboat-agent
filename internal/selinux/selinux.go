// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package selinux gives programs the Agent installs under its state
// directory SELinux's type for programs. Files there get the type of state
// (var_lib_t), which systemd may refuse to start; a restorecon of the state
// directory sets it back, so callers label a program before each start.
package selinux

import (
	"fmt"
	"strings"
)

// ProgramType is the SELinux type of ordinary programs, as in /usr/bin.
const ProgramType = "bin_t"

// WithType returns an SELinux file label (user:role:type, then the level
// where there is one) with its type replaced, and whether that changed it.
func WithType(label, typ string) (string, bool, error) {
	label = strings.TrimRight(label, "\x00")
	f := strings.SplitN(label, ":", 4)
	if len(f) < 3 || f[2] == "" {
		return "", false, fmt.Errorf("not an SELinux label: %q", label)
	}
	if f[2] == typ {
		return label, false, nil
	}
	f[2] = typ
	return strings.Join(f, ":"), true, nil
}
