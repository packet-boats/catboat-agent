// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"os/user"
	"strconv"
	"syscall"
)

// capNetBindService is CAP_NET_BIND_SERVICE from linux/capability.h.
const capNetBindService = 10

// childAttr is how the engine starts as a child process: in a process group
// of its own, so it outlives an Agent that exits, and as name when it is
// set, keeping only the capability to bind ports below 1024, as the engine
// unit does.
func childAttr(name string) (*syscall.SysProcAttr, error) {
	attr := &syscall.SysProcAttr{Setpgid: true}
	if name == "" {
		return attr, nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	attr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}
	attr.AmbientCaps = []uintptr{capNetBindService}
	return attr, nil
}
