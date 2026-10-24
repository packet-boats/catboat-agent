// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package singbox

import (
	"errors"
	"os/exec"
	"syscall"
)

func childAttr(name string) (*syscall.SysProcAttr, error) {
	if name != "" {
		return nil, errors.New("an engine user is only supported on Linux")
	}
	return &syscall.SysProcAttr{Setpgid: true}, nil
}

func startChild(cmd *exec.Cmd, harden bool) error { return cmd.Start() }
