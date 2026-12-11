// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package virt tells what the Host runs in, a virtual machine, a container
// or neither, and the CPU and memory limits of the cgroups the Agent can
// see. A container VPS without lxcfs shows the machine's memory and CPUs in
// /proc, so these say what the Host really has. Everything is read from
// files under /run, /proc and /sys and from the CPU's hypervisor leaf; no
// program is run.
package virt

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Kinds, as HostFacts.virtualization reports them.
const (
	KVM            = "kvm"
	Xen            = "xen"
	VMware         = "vmware"
	HyperV         = "hyperv"
	OtherVM        = "other_vm"
	LXC            = "lxc"
	OpenVZ         = "openvz"
	Nspawn         = "systemd-nspawn"
	Docker         = "docker"
	Podman         = "podman"
	OtherContainer = "other_container"
	None           = "none"
	Unknown        = "unknown"
)

// Containers are the kinds that share the machine's kernel.
var Containers = []string{LXC, OpenVZ, Nspawn, Docker, Podman, OtherContainer}

// Probe reads one system. The zero value reads this one.
type Probe struct {
	// Root is where the files are read from; empty is /. Tests point it at
	// a directory of fixtures.
	Root string
	// CPUID returns the CPU's hypervisor vendor (leaf 0x40000000) and
	// whether the hypervisor bit is set; ok is false where there is no
	// CPUID. Nil reads this CPU's.
	CPUID func() (vendor string, hypervisor, ok bool)
}

func (p Probe) path(name string) string {
	if p.Root == "" {
		return name
	}
	return filepath.Join(p.Root, name)
}

func (p Probe) read(name string) (string, bool) {
	b, err := os.ReadFile(p.path(name))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(strings.TrimRight(string(b), "\x00")), true
}

func (p Probe) exists(name string) bool {
	_, err := os.Lstat(p.path(name))
	return err == nil
}

// Kind is what the system runs in: a container first, since a container
// in a virtual machine is limited as a container is, then a virtual
// machine, else None, or Unknown when nothing could be read.
func (p Probe) Kind() string {
	if k := p.container(); k != "" {
		return k
	}
	return p.machine()
}

func (p Probe) container() string {
	// OpenVZ and Virtuozzo: /proc/vz is in containers and on the node,
	// /proc/bc only on the node.
	if p.exists("/proc/vz") && !p.exists("/proc/bc") {
		return OpenVZ
	}
	// What the container manager puts in place when it starts the
	// container comes before files the image can carry: an image made for
	// Docker can hold a /.dockerenv, or a /run/systemd/container saying
	// docker (Ubuntu's do), and Podman, LXC and systemd-nspawn keep the
	// image's /run unless something mounts a fresh one over it.
	if p.exists("/run/.containerenv") {
		return Podman
	}
	if v, ok := p.read("/run/host/container-manager"); ok {
		if k, ok := knownContainer(v); ok {
			return k
		}
	}
	// Most container managers set container= in the environment of the
	// first process.
	env := p.initContainer()
	if k, ok := knownContainer(env); ok {
		return k
	}
	if p.exists("/.dockerenv") {
		return Docker
	}
	// systemd writes what started it in a container here, but the file can
	// also come with the image.
	if v, ok := p.read("/run/systemd/container"); ok && v != "" {
		return containerName(v)
	}
	if env != "" { // a container= this package has no kind for, such as oci
		return OtherContainer
	}
	return ""
}

// initContainer is the first non-empty container= in the environment of
// the first process, or "".
func (p Probe) initContainer() string {
	b, err := os.ReadFile(p.path("/proc/1/environ"))
	if err != nil {
		return ""
	}
	for _, kv := range bytes.Split(b, []byte{0}) {
		if v, ok := bytes.CutPrefix(kv, []byte("container=")); ok && len(v) > 0 {
			return string(v)
		}
	}
	return ""
}

// knownContainer is containerName for the values that name a kind of their
// own; ok is false for the rest, which containerName calls OtherContainer.
func knownContainer(v string) (kind string, ok bool) {
	kind = containerName(v)
	return kind, kind != OtherContainer
}

func containerName(v string) string {
	switch v = strings.ToLower(strings.TrimSpace(v)); {
	case strings.HasPrefix(v, "lxc"): // lxc, lxc-libvirt
		return LXC
	case v == "systemd-nspawn":
		return Nspawn
	case v == "docker":
		return Docker
	case v == "podman":
		return Podman
	case v == "openvz":
		return OpenVZ
	}
	return OtherContainer
}

// cpuidVendors are hypervisor vendor signatures (CPUID leaf 0x40000000).
var cpuidVendors = map[string]string{
	"KVMKVMKVM":    KVM,
	"Linux KVM Hv": KVM, // KVM with Hyper-V enlightenments
	"XenVMMXenVMM": Xen,
	"VMwareVMware": VMware,
	"Microsoft Hv": HyperV,
}

// dmiVendors match /sys/class/dmi/id, in order.
var dmiVendors = []struct{ match, kind string }{
	{"KVM", KVM},
	{"Amazon EC2", KVM}, // Nitro; a .metal instance is bare metal
	{"Google", KVM},
	{"DigitalOcean", KVM},
	{"Hetzner", KVM},
	{"Alibaba Cloud", KVM},
	{"VMware", VMware},
	{"VMW", VMware},
	{"Xen", Xen},
	{"Microsoft Corporation Virtual Machine", HyperV},
	{"QEMU", OtherVM},
	{"innotek GmbH", OtherVM},
	{"VirtualBox", OtherVM},
	{"Oracle Corporation", OtherVM},
	{"Bochs", OtherVM},
	{"Parallels", OtherVM},
	{"BHYVE", OtherVM},
	{"OpenStack", OtherVM},
}

func (p Probe) machine() string {
	if v, ok := p.read("/sys/hypervisor/type"); ok && v == "xen" {
		return Xen
	}
	cpuid := p.CPUID
	if cpuid == nil {
		cpuid = hostCPUID
	}
	vendor, hv, cpuidOK := cpuid()
	if hv {
		if k, ok := cpuidVendors[strings.TrimRight(vendor, "\x00 ")]; ok {
			return k
		}
	}
	dmi := map[string]string{}
	var all []string
	for _, f := range []string{"sys_vendor", "product_name", "board_vendor", "bios_vendor"} {
		if v, ok := p.read("/sys/class/dmi/id/" + f); ok && v != "" {
			dmi[f] = v
			all = append(all, v)
		}
	}
	if len(all) > 0 {
		if dmi["sys_vendor"] == "Amazon EC2" && strings.HasSuffix(dmi["product_name"], ".metal") {
			return None
		}
		joined := strings.Join(all, " ")
		for _, v := range dmiVendors {
			if strings.Contains(joined, v.match) {
				return v.kind
			}
		}
	}
	if hv {
		return OtherVM
	}
	if s, ok := p.read("/proc/cpuinfo"); ok && cpuinfoHypervisor(s) {
		return OtherVM
	}
	if cpuidOK || len(all) > 0 {
		return None
	}
	return Unknown
}

func cpuinfoHypervisor(s string) bool {
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if ok && strings.TrimSpace(k) == "flags" && strings.Contains(" "+v+" ", " hypervisor ") {
			return true
		}
	}
	return false
}

var (
	once   sync.Once
	cached string
)

// Detect is this system's Kind, read once: what a Host runs in does not
// change while the Agent runs.
func Detect() string {
	once.Do(func() { cached = Probe{}.Kind() })
	return cached
}

// IsContainer reports whether kind shares the machine's kernel.
func IsContainer(kind string) bool {
	for _, c := range Containers {
		if c == kind {
			return true
		}
	}
	return false
}

// noLimit is what cgroup v1 reports as an unlimited memory.limit_in_bytes:
// the largest page-aligned int64, or near it.
const noLimit = 1 << 60

// Limits are the lowest CPU and memory limits along the cgroups this
// process can see, its own and the ones above it up to the root of the
// cgroup mount. ok is false when none sets one.
func (p Probe) Limits() (cores float64, coresOK bool, memory uint64, memoryOK bool) {
	cg, err := os.ReadFile(p.path("/proc/self/cgroup"))
	if err != nil {
		return
	}
	mi, err := os.ReadFile(p.path("/proc/self/mountinfo"))
	if err != nil {
		return
	}
	mounts := parseMountinfo(string(mi))
	for _, l := range strings.Split(strings.TrimSpace(string(cg)), "\n") {
		parts := strings.SplitN(l, ":", 3)
		if len(parts) != 3 {
			continue
		}
		ctrls, cgPath := strings.Split(parts[1], ","), parts[2]
		v2 := parts[0] == "0" && parts[1] == ""
		for _, m := range mounts {
			var memFile, cpuFile string
			switch {
			case v2 && m.fstype == "cgroup2":
				memFile, cpuFile = "memory.max", "cpu.max"
			case !v2 && m.fstype == "cgroup":
				if has(ctrls, "memory") && has(m.options, "memory") {
					memFile = "memory.limit_in_bytes"
				}
				if has(ctrls, "cpu") && has(m.options, "cpu") {
					cpuFile = "cpu.cfs_quota_us"
				}
			}
			if memFile == "" && cpuFile == "" {
				continue
			}
			for _, dir := range p.ancestors(m, cgPath) {
				if memFile != "" {
					if n, ok := p.memoryLimit(filepath.Join(dir, memFile)); ok && (!memoryOK || n < memory) {
						memory, memoryOK = n, true
					}
				}
				if cpuFile != "" {
					if c, ok := p.cpuLimit(dir, cpuFile); ok && (!coresOK || c < cores) {
						cores, coresOK = c, true
					}
				}
			}
		}
	}
	return
}

type mount struct {
	root, point, fstype string
	options             []string
}

// parseMountinfo keeps the cgroup mounts of /proc/self/mountinfo.
func parseMountinfo(s string) []mount {
	var out []mount
	for _, l := range strings.Split(s, "\n") {
		pre, post, ok := strings.Cut(l, " - ")
		if !ok {
			continue
		}
		f, g := strings.Fields(pre), strings.Fields(post)
		if len(f) < 5 || len(g) < 3 || (g[0] != "cgroup" && g[0] != "cgroup2") {
			continue
		}
		out = append(out, mount{root: unescape(f[3]), point: unescape(f[4]), fstype: g[0], options: strings.Split(g[2], ",")})
	}
	return out
}

// unescape undoes mountinfo's octal escapes of space, tab, newline and
// backslash.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ancestors are the directories of cgPath and each cgroup above it that
// the mount shows, the process's own first.
func (p Probe) ancestors(m mount, cgPath string) []string {
	root := strings.TrimSuffix(m.root, "/")
	if cgPath != m.root && !strings.HasPrefix(cgPath, root+"/") {
		return nil
	}
	rel := strings.TrimPrefix(cgPath, root)
	var out []string
	for {
		out = append(out, p.path(filepath.Join(m.point, rel)))
		if rel == "" || rel == "/" {
			return out
		}
		rel = filepath.Dir(rel)
		if rel == "." {
			rel = ""
		}
	}
}

func (p Probe) memoryLimit(file string) (uint64, bool) {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n == 0 || n >= noLimit {
		return 0, false // "max", or v1's unlimited
	}
	return n, true
}

func (p Probe) cpuLimit(dir, name string) (float64, bool) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return 0, false
	}
	var quota, period string
	if name == "cpu.max" {
		f := strings.Fields(string(b))
		if len(f) != 2 {
			return 0, false
		}
		quota, period = f[0], f[1]
	} else {
		pb, err := os.ReadFile(filepath.Join(dir, "cpu.cfs_period_us"))
		if err != nil {
			return 0, false
		}
		quota, period = strings.TrimSpace(string(b)), strings.TrimSpace(string(pb))
	}
	q, err1 := strconv.ParseFloat(quota, 64) // "max" and -1 are no limit
	per, err2 := strconv.ParseFloat(period, 64)
	if err1 != nil || err2 != nil || q <= 0 || per <= 0 {
		return 0, false
	}
	return q / per, true
}

func has(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
