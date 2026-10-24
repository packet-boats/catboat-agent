// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"fmt"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"syscall"
)

// capNetBindService is CAP_NET_BIND_SERVICE from linux/capability.h, and
// prSetNoNewPrivs PR_SET_NO_NEW_PRIVS from linux/prctl.h.
const (
	capNetBindService = 10
	prSetNoNewPrivs   = 38
)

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

// startChild starts the engine's cmd. When it runs as its own user, cmd
// starts from a thread that can no longer gain privileges and keeps only
// CAP_NET_BIND_SERVICE in its bounding set, as the engine unit does. The
// engine inherits both, so a setuid program cannot give it root back. Both
// are set per thread, so that thread does nothing else and ends afterwards.
func startChild(cmd *exec.Cmd, harden bool) error {
	if !harden {
		return cmd.Start()
	}
	errc := make(chan error, 1)
	go func() {
		// Never unlocked, so the thread ends with this goroutine.
		runtime.LockOSThread()
		errc <- func() error {
			if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
				return fmt.Errorf("no_new_privs: %w", e)
			}
			for c := uintptr(0); ; c++ {
				if c == capNetBindService {
					continue
				}
				_, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, syscall.PR_CAPBSET_DROP, c, 0, 0, 0, 0)
				if e == syscall.EINVAL {
					break // past the kernel's last capability
				}
				if e != 0 {
					return fmt.Errorf("dropping capability %d: %w", c, e)
				}
			}
			return cmd.Start()
		}()
	}()
	return <-errc
}
