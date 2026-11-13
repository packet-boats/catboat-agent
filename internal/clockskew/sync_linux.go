// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package clockskew

import "golang.org/x/sys/unix"

// Synchronized reports whether the kernel considers the clock synchronized,
// as chrony and systemd-timesyncd leave it: STA_UNSYNC clear and adjtimex
// not answering TIME_ERROR. ok is false when adjtimex fails.
func Synchronized() (synced, ok bool) {
	var tx unix.Timex
	state, err := unix.Adjtimex(&tx)
	if err != nil {
		return false, false
	}
	return tx.Status&unix.STA_UNSYNC == 0 && state != unix.TIME_ERROR, true
}
