// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"fmt"
	"strings"
)

// programType is the SELinux type of ordinary programs, as in /usr/bin.
const programType = "bin_t"

// withType returns an SELinux file label (user:role:type, then the level
// where there is one) with its type replaced, and whether that changed it.
func withType(label, typ string) (string, bool, error) {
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
