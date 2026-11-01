// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package selinux

// LabelProgram does nothing where there is no SELinux.
func LabelProgram(string) error { return nil }
