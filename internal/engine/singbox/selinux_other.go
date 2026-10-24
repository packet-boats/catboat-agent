// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package singbox

func labelProgram(string) error { return nil }
