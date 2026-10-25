// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package sysstat

func diskSpace(string) (total, avail uint64, ok bool) { return 0, 0, false }
