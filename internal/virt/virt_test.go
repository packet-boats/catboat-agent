// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package virt

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func noCPUID() (string, bool, bool)   { return "", false, false }
func bareCPUID() (string, bool, bool) { return "", false, true }

func TestKind(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		cpuid func() (string, bool, bool)
		want  string
	}{
		{"kvm by cpuid", nil, func() (string, bool, bool) { return "KVMKVMKVM\x00\x00\x00", true, true }, KVM},
		{"hyper-v by cpuid", nil, func() (string, bool, bool) { return "Microsoft Hv", true, true }, HyperV},
		{"vmware by cpuid", nil, func() (string, bool, bool) { return "VMwareVMware", true, true }, VMware},
		{"unknown hypervisor", nil, func() (string, bool, bool) { return "SomethingNew", true, true }, OtherVM},
		{"xen by sysfs", map[string]string{"/sys/hypervisor/type": "xen\n"}, bareCPUID, Xen},
		{"aws nitro arm64", map[string]string{"/sys/class/dmi/id/sys_vendor": "Amazon EC2\n", "/sys/class/dmi/id/product_name": "c7g.large\n"}, noCPUID, KVM},
		{"aws metal", map[string]string{"/sys/class/dmi/id/sys_vendor": "Amazon EC2\n", "/sys/class/dmi/id/product_name": "c7g.metal\n"}, noCPUID, None},
		{"qemu by dmi", map[string]string{"/sys/class/dmi/id/sys_vendor": "QEMU\n"}, noCPUID, OtherVM},
		{"hypervisor flag", map[string]string{"/proc/cpuinfo": "processor\t: 0\nflags\t\t: fpu vme hypervisor lahf_lm\n"}, noCPUID, OtherVM},
		{"bare metal", map[string]string{"/sys/class/dmi/id/sys_vendor": "Dell Inc.\n"}, bareCPUID, None},
		{"nothing readable", nil, noCPUID, Unknown},
		{"lxc by systemd", map[string]string{"/run/systemd/container": "lxc\n"}, func() (string, bool, bool) { return "KVMKVMKVM", true, true }, LXC},
		{"lxc by environ", map[string]string{"/proc/1/environ": "PATH=/bin\x00container=lxc\x00"}, bareCPUID, LXC},
		{"nspawn", map[string]string{"/run/systemd/container": "systemd-nspawn"}, bareCPUID, Nspawn},
		{"docker", map[string]string{"/.dockerenv": ""}, bareCPUID, Docker},
		{"podman", map[string]string{"/run/.containerenv": "engine=\"podman-5\"\n"}, bareCPUID, Podman},
		{"podman by environ", map[string]string{"/proc/1/environ": "container=podman\x00"}, bareCPUID, Podman},
		{"wsl", map[string]string{"/run/systemd/container": "wsl\n"}, bareCPUID, OtherContainer},
		{"openvz", map[string]string{"/proc/vz/veinfo": ""}, bareCPUID, OpenVZ},
		{"openvz node", map[string]string{"/proc/vz/veinfo": "", "/proc/bc/0/resources": ""}, bareCPUID, None},
		// What the runtime sets wins over what an image made for Docker
		// carries: Ubuntu's ships /run/systemd/container saying docker.
		{"podman, image's systemd file", map[string]string{"/run/.containerenv": "engine=\"podman-5\"\n", "/proc/1/environ": "PATH=/bin\x00container=podman\x00", "/run/systemd/container": "docker\n"}, bareCPUID, Podman},
		{"lxc, docker image's files", map[string]string{"/proc/1/environ": "PATH=/bin\x00container=lxc\x00", "/.dockerenv": "", "/run/systemd/container": "docker\n"}, bareCPUID, LXC},
		{"docker, image's systemd file", map[string]string{"/.dockerenv": "", "/run/systemd/container": "docker\n"}, bareCPUID, Docker},
		{"oci by environ, dockerenv", map[string]string{"/proc/1/environ": "container=oci\x00", "/.dockerenv": ""}, bareCPUID, Docker},
		{"oci by environ", map[string]string{"/proc/1/environ": "container=oci\x00"}, bareCPUID, OtherContainer},
		{"nspawn by environ", map[string]string{"/proc/1/environ": "container=systemd-nspawn\x00"}, bareCPUID, Nspawn},
		{"podman by container-manager", map[string]string{"/run/host/container-manager": "podman\n"}, bareCPUID, Podman},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, c.files)
			if got := (Probe{Root: root, CPUID: c.cpuid}).Kind(); got != c.want {
				t.Errorf("Kind = %q, want %q", got, c.want)
			}
		})
	}
}

func TestLimits(t *testing.T) {
	const v2mount = "30 23 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw,nsdelegate\n"
	for _, c := range []struct {
		name     string
		files    map[string]string
		cores    float64
		coresOK  bool
		memory   uint64
		memoryOK bool
	}{{
		// An LXC container: limits on the container's own
		// cgroup, which its cgroup namespace shows as the root.
		name: "lxc v2",
		files: map[string]string{
			"/proc/self/cgroup":                    "0::/init.scope\n",
			"/proc/self/mountinfo":                 "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n" + v2mount,
			"/sys/fs/cgroup/memory.max":            "536870912\n",
			"/sys/fs/cgroup/cpu.max":               "50000 100000\n",
			"/sys/fs/cgroup/init.scope/memory.max": "max\n",
			"/sys/fs/cgroup/init.scope/cpu.max":    "max 100000\n",
		},
		cores: 0.5, coresOK: true, memory: 536870912, memoryOK: true,
	}, {
		name: "systemd host, unit limit lower than the slice's",
		files: map[string]string{
			"/proc/self/cgroup":                                            "0::/system.slice/catboat-agent.service\n",
			"/proc/self/mountinfo":                                         v2mount,
			"/sys/fs/cgroup/system.slice/memory.max":                       "2147483648\n",
			"/sys/fs/cgroup/system.slice/catboat-agent.service/memory.max": "1073741824\n",
			"/sys/fs/cgroup/system.slice/catboat-agent.service/cpu.max":    "max 100000\n",
		},
		memory: 1 << 30, memoryOK: true,
	}, {
		name: "no limits",
		files: map[string]string{
			"/proc/self/cgroup":    "0::/system.slice/catboat-agent.service\n",
			"/proc/self/mountinfo": v2mount,
			"/sys/fs/cgroup/system.slice/catboat-agent.service/memory.max": "max\n",
			"/sys/fs/cgroup/system.slice/catboat-agent.service/cpu.max":    "max 100000\n",
		},
	}, {
		name: "docker without a cgroup namespace",
		files: map[string]string{
			"/proc/self/cgroup":         "0::/docker/abc\n",
			"/proc/self/mountinfo":      "30 23 0:26 /docker/abc /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n",
			"/sys/fs/cgroup/memory.max": "536870912\n",
			"/sys/fs/cgroup/cpu.max":    "50000 100000\n",
		},
		cores: 0.5, coresOK: true, memory: 536870912, memoryOK: true,
	}, {
		name: "cgroup v1",
		files: map[string]string{
			"/proc/self/cgroup": "12:memory:/lxc/c1\n11:cpu,cpuacct:/lxc/c1\n1:name=systemd:/lxc/c1\n",
			"/proc/self/mountinfo": "40 30 0:35 /lxc/c1 /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n" +
				"41 30 0:36 /lxc/c1 /sys/fs/cgroup/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct\n" +
				"42 30 0:37 /lxc/c1 /sys/fs/cgroup/systemd rw - cgroup cgroup rw,xattr,name=systemd\n",
			"/sys/fs/cgroup/memory/memory.limit_in_bytes":  "536870912\n",
			"/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us":  "50000\n",
			"/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_period_us": "100000\n",
		},
		cores: 0.5, coresOK: true, memory: 536870912, memoryOK: true,
	}, {
		name: "cgroup v1 unlimited",
		files: map[string]string{
			"/proc/self/cgroup":                            "12:memory:/\n11:cpu,cpuacct:/\n",
			"/proc/self/mountinfo":                         "40 30 0:35 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n41 30 0:36 / /sys/fs/cgroup/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct\n",
			"/sys/fs/cgroup/memory/memory.limit_in_bytes":  "9223372036854771712\n",
			"/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us":  "-1\n",
			"/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_period_us": "100000\n",
		},
	}, {
		name:  "nothing readable",
		files: map[string]string{},
	}} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, c.files)
			cores, coresOK, mem, memOK := Probe{Root: root}.Limits()
			if cores != c.cores || coresOK != c.coresOK || mem != c.memory || memOK != c.memoryOK {
				t.Errorf("Limits = %v %v %v %v, want %v %v %v %v", cores, coresOK, mem, memOK, c.cores, c.coresOK, c.memory, c.memoryOK)
			}
		})
	}
}

func TestThisSystem(t *testing.T) {
	k := Detect()
	cores, cok, mem, mok := Probe{}.Limits()
	t.Logf("kind %s, cpu limit %v (%v), memory limit %v (%v)", k, cores, cok, mem, mok)
	if k == "" {
		t.Fatal("empty kind")
	}
}
