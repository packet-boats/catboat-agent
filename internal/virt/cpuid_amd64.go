// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package virt

func cpuid(leaf, sub uint32) (eax, ebx, ecx, edx uint32)

// hostCPUID reads the hypervisor bit (leaf 1, ECX bit 31) and, when it is
// set, the hypervisor's vendor signature (leaf 0x40000000).
func hostCPUID() (vendor string, hypervisor, ok bool) {
	_, _, ecx, _ := cpuid(1, 0)
	if ecx&(1<<31) == 0 {
		return "", false, true
	}
	_, b, c, d := cpuid(0x40000000, 0)
	var sig [12]byte
	for i, r := range []uint32{b, c, d} {
		sig[i*4], sig[i*4+1], sig[i*4+2], sig[i*4+3] = byte(r), byte(r>>8), byte(r>>16), byte(r>>24)
	}
	return string(sig[:]), true, true
}
