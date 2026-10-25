// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package sysstat

import "syscall"

// diskSpace is the size of the file system that holds dir and the space
// left on it for users other than root.
func diskSpace(dir string) (total, avail uint64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil || st.Blocks == 0 {
		return 0, 0, false
	}
	bs := uint64(st.Bsize)
	return st.Blocks * bs, st.Bavail * bs, true
}
