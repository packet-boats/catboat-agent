// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package selinux

import "testing"

func TestWithType(t *testing.T) {
	for in, want := range map[string]string{
		"system_u:object_r:var_lib_t:s0":          "system_u:object_r:bin_t:s0",
		"unconfined_u:object_r:var_lib_t:s0\x00":  "unconfined_u:object_r:bin_t:s0",
		"system_u:object_r:var_lib_t:s0:c0.c1023": "system_u:object_r:bin_t:s0:c0.c1023",
		"system_u:object_r:var_lib_t":             "system_u:object_r:bin_t",
	} {
		if got, changed, err := WithType(in, "bin_t"); err != nil || !changed || got != want {
			t.Errorf("%q: %q %v %v, want %q", in, got, changed, err, want)
		}
	}
	if _, changed, err := WithType("system_u:object_r:bin_t:s0", "bin_t"); err != nil || changed {
		t.Errorf("already bin_t: changed %v, err %v", changed, err)
	}
	if _, _, err := WithType("bin_t", "bin_t"); err == nil {
		t.Error("a bare type is not a label")
	}
}
