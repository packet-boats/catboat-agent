// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

//go:build !amd64

package virt

// hostCPUID: other CPUs have no CPUID; /sys/class/dmi/id tells instead.
func hostCPUID() (vendor string, hypervisor, ok bool) { return "", false, false }
