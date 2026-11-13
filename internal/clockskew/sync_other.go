// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package clockskew

// Synchronized can't be read here.
func Synchronized() (synced, ok bool) { return false, false }
