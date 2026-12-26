// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package uninstall

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
)

type fakeHost struct {
	root  string
	state string
	ran   []string
	out   bytes.Buffer
}

func newFakeHost(t *testing.T, files ...string) *fakeHost {
	h := &fakeHost{root: t.TempDir()}
	h.state = filepath.Join(h.root, "var/lib/catboat-agent")
	for _, f := range append(files, "var/lib/catboat-agent/releases/3/config.json") {
		p := filepath.Join(h.root, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *fakeHost) options(init string) Options {
	return Options{StateDir: h.state, Marker: "decommissioned", EngineUser: "catboat-test-no-such-user", Init: init, Out: &h.out, Root: h.root,
		Run: func(name string, args ...string) error {
			h.ran = append(h.ran, strings.Join(append([]string{name}, args...), " "))
			return nil
		}}
}

func (h *fakeHost) left() []string {
	var out []string
	filepath.WalkDir(h.root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(h.root, p)
			out = append(out, rel)
		}
		return nil
	})
	return out
}

// On a removed Host, everything the install script and the Agent put there
// goes, and the service is stopped first.
func TestUninstallSystemd(t *testing.T) {
	h := newFakeHost(t, "var/lib/catboat-agent/decommissioned", "etc/systemd/system/catboat-agent.service", "usr/local/bin/catboat-agent",
		"etc/hostname")
	if err := Run(h.options("systemd")); err != nil {
		t.Fatal(err)
	}
	if left := h.left(); !slices.Equal(left, []string{"etc/hostname"}) {
		t.Errorf("left: %v", left)
	}
	want := []string{"systemctl disable --now catboat-agent.service", "systemctl stop chantey@*.service", "systemctl daemon-reload"}
	if !slices.Equal(h.ran, want) {
		t.Errorf("ran %v, want %v", h.ran, want)
	}
	if !strings.Contains(h.out.String(), "removed "+filepath.Join(h.root, Binary)) {
		t.Errorf("output: %s", h.out.String())
	}
}

// A service that Catboat took over can start again; its other drop-ins stay.
func TestUninstallTakenOver(t *testing.T) {
	const units = "run/systemd/system/"
	h := newFakeHost(t, "var/lib/catboat-agent/decommissioned", "etc/systemd/system/catboat-agent.service",
		units+"sing-box.service.d/"+singbox.KeptStoppedDropIn, units+"xray.service.d/"+singbox.KeptStoppedDropIn, units+"xray.service.d/10-local.conf")
	if err := Run(h.options("systemd")); err != nil {
		t.Fatal(err)
	}
	if left := h.left(); !slices.Equal(left, []string{units + "xray.service.d/10-local.conf"}) {
		t.Errorf("left: %v", left)
	}
	if exists(filepath.Join(h.root, units+"sing-box.service.d")) {
		t.Error("the empty drop-in directory stays")
	}
	if !slices.Contains(h.ran, "systemctl daemon-reload") || !strings.Contains(h.out.String(), "sing-box.service, which Catboat had taken over, can start again") {
		t.Errorf("ran %v, output: %s", h.ran, h.out.String())
	}
}

// The install script links the binary to the Agent's current release in
// the state directory; the link goes too, though the state directory goes
// first.
func TestUninstallLinkedBinary(t *testing.T) {
	h := newFakeHost(t, "var/lib/catboat-agent/decommissioned", "var/lib/catboat-agent/agent/1.0.0/catboat-agent")
	os.Symlink("1.0.0", filepath.Join(h.state, "agent/current"))
	bin := filepath.Join(h.root, Binary)
	os.MkdirAll(filepath.Dir(bin), 0o755)
	if err := os.Symlink(filepath.Join(h.state, "agent/current/catboat-agent"), bin); err != nil {
		t.Fatal(err)
	}
	if err := Run(h.options("")); err != nil {
		t.Fatal(err)
	}
	if left := h.left(); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
}

func TestUninstallOpenRC(t *testing.T) {
	h := newFakeHost(t, "var/lib/catboat-agent/decommissioned", "etc/init.d/catboat-agent", "etc/logrotate.d/catboat-agent",
		"var/log/catboat-agent.log", "usr/local/bin/catboat-agent")
	if err := Run(h.options("openrc")); err != nil {
		t.Fatal(err)
	}
	if left := h.left(); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
	if want := []string{"rc-service catboat-agent stop", "rc-update del catboat-agent default"}; !slices.Equal(h.ran, want) {
		t.Errorf("ran %v, want %v", h.ran, want)
	}
}

// A Host still in Catboat keeps its Agent unless forced.
func TestUninstallStillEnrolled(t *testing.T) {
	h := newFakeHost(t, "var/lib/catboat-agent/enrollment.json", "usr/local/bin/catboat-agent")
	if err := Run(h.options("systemd")); !errors.Is(err, ErrStillEnrolled) {
		t.Fatalf("enrolled: %v", err)
	}
	if len(h.ran) != 0 || len(h.left()) != 3 {
		t.Fatalf("an enrolled Host was changed: ran %v, left %v", h.ran, h.left())
	}
	o := h.options("")
	o.Force = true
	if err := Run(o); err != nil {
		t.Fatal(err)
	}
	if left := h.left(); len(left) != 0 {
		t.Errorf("left after --force: %v", left)
	}
}

// An engine the Agent runs as a child process is stopped from its PID file,
// and only when that process runs the engine binary the file names.
func TestUninstallStopsChildEngine(t *testing.T) {
	h := newFakeHost(t, "var/lib/catboat-agent/decommissioned")
	bin := filepath.Join(h.state, "engines/1.14.4/chantey")
	os.MkdirAll(filepath.Dir(bin), 0o755)
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep to stand in for the engine")
	}
	b, _ := os.ReadFile(sleep)
	if err := os.WriteFile(bin, b, 0o755); err != nil {
		t.Fatal(err)
	}
	engine := exec.Command(bin, "60")
	engine.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	other := exec.Command(sleep, "60")
	for _, c := range []*exec.Cmd{engine, other} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	}
	exited := make(chan error, 1)
	go func() { exited <- engine.Wait() }()

	// A PID file whose process runs another binary is left alone.
	pidFile := filepath.Join(h.state, "engine.pid")
	os.WriteFile(pidFile, []byte(fmt.Sprintf(`{"pid":%d,"binary":%q}`, other.Process.Pid, bin)), 0o600)
	if err := stopChild(h.state); err != nil {
		t.Fatal(err)
	}
	if syscall.Kill(other.Process.Pid, 0) != nil {
		t.Fatal("stopped a process that is not the engine")
	}

	os.WriteFile(pidFile, []byte(fmt.Sprintf(`{"pid":%d,"binary":%q}`, engine.Process.Pid, bin)), 0o600)
	if err := Run(h.options("")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine still runs")
	}
	if left := h.left(); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
}
