// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

// A pinned source address must be an IP address on this Host; none is fine.
func TestCheckSourceAddress(t *testing.T) {
	for _, a := range []string{"", "127.0.0.1"} {
		if err := checkSourceAddress(a); err != nil {
			t.Errorf("%q: %v", a, err)
		}
	}
	if err := checkSourceAddress("vps-a.example.com"); err == nil || !strings.Contains(err.Error(), "not an IP address") {
		t.Errorf("a name: %v", err)
	}
	// 192.0.2.1 (TEST-NET-1) is on no interface of a test machine, as a
	// public address behind NAT is not on the Host.
	if err := checkSourceAddress("192.0.2.1"); err == nil || !strings.Contains(err.Error(), "behind NAT") {
		t.Errorf("an address of no interface: %v", err)
	}
}
