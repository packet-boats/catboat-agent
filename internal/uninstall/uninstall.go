// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package uninstall removes the Agent from a Host: the service, the engine
// and its system user, the state directory, and the Agent's program, which
// is what the install script and the Agent put there.
package uninstall

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
)

// The paths the control plane's install script writes.
const (
	Binary          = "/usr/local/bin/catboat-agent"
	SystemdUnit     = "/etc/systemd/system/catboat-agent.service"
	OpenRCService   = "/etc/init.d/catboat-agent"
	OpenRCLogrotate = "/etc/logrotate.d/catboat-agent"
	OpenRCLog       = "/var/log/catboat-agent.log"
)

// ErrStillEnrolled refuses to uninstall from a Host that is still in
// Catboat, without Force.
var ErrStillEnrolled = errors.New("this Host is still in Catboat: remove it there first (the Host's page, Remove host), " +
	"or pass --force to remove the Agent anyway; Catboat then sees the Host offline")

type Options struct {
	StateDir string
	// Marker is the file the Agent leaves in StateDir once the Host was
	// removed from Catboat.
	Marker string
	// EngineUser is the engine's system user, removed when it is the one
	// the Agent made: no home, no login.
	EngineUser string
	// Force uninstalls from a Host that is still enrolled.
	Force bool
	// Init is the service manager: systemd, openrc, or empty for none.
	Init string
	Out  io.Writer
	// Root is put before every path, for tests.
	Root string
	// Run runs a command; tests record them instead.
	Run func(name string, args ...string) error
}

func (o *Options) path(p string) string { return filepath.Join(o.Root, p) }

// Run removes the Agent. A step that fails is reported and the others still
// run; the error lists what is left.
func Run(o Options) error {
	enrolled := exists(filepath.Join(o.StateDir, "enrollment.json")) && !exists(filepath.Join(o.StateDir, o.Marker))
	if enrolled && !o.Force {
		return ErrStillEnrolled
	}
	var left []string
	step := func(what string, err error) {
		if err != nil {
			fmt.Fprintf(o.Out, "could not %s: %v\n", what, err)
			left = append(left, what)
		}
	}

	// The Agent first, so that it does not start the engine again.
	switch o.Init {
	case "systemd":
		if exists(o.path(SystemdUnit)) {
			step("stop and disable catboat-agent.service", o.Run("systemctl", "disable", "--now", "catboat-agent.service"))
		}
		// The engine as a unit of its own; nothing to stop is no error.
		o.Run("systemctl", "stop", "chantey@*.service")
	case "openrc":
		if exists(o.path(OpenRCService)) {
			step("stop the catboat-agent service", o.Run("rc-service", "catboat-agent", "stop"))
			step("remove catboat-agent from the default runlevel", o.Run("rc-update", "del", "catboat-agent", "default"))
		}
	}
	step("stop the engine", stopChild(o.StateDir))

	// Services Catboat took over can start again.
	kept, _ := filepath.Glob(o.path(filepath.Join("/run/systemd/system", "*.d", singbox.KeptStoppedDropIn)))
	for _, p := range kept {
		if err := os.Remove(p); err != nil {
			step("remove "+p, err)
			continue
		}
		os.Remove(filepath.Dir(p)) // only when that leaves it empty
		unit := strings.TrimSuffix(filepath.Base(filepath.Dir(p)), ".d")
		fmt.Fprintf(o.Out, "%s, which Catboat had taken over, can start again: systemctl enable --now %s\n", unit, unit)
	}

	for _, p := range []string{o.StateDir, o.path(SystemdUnit), o.path(OpenRCService), o.path(OpenRCLogrotate), o.path(OpenRCLog), o.path(Binary)} {
		if !exists(p) {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			step("remove "+p, err)
			continue
		}
		fmt.Fprintf(o.Out, "removed %s\n", p)
	}
	if o.Init == "systemd" {
		o.Run("systemctl", "daemon-reload")
	}
	if u, err := user.Lookup(o.EngineUser); err == nil && u.HomeDir == "/nonexistent" {
		cmd := []string{"userdel", o.EngineUser}
		if _, err := os.Stat("/usr/sbin/userdel"); err != nil {
			cmd = []string{"deluser", o.EngineUser} // BusyBox, as on Alpine
		}
		if err := o.Run(cmd[0], cmd[1:]...); err != nil {
			step("remove the user "+o.EngineUser, err)
		} else {
			fmt.Fprintf(o.Out, "removed the user %s\n", o.EngineUser)
		}
	}
	if len(left) > 0 {
		return fmt.Errorf("the Agent is removed except: %v", left)
	}
	fmt.Fprintln(o.Out, "the Catboat Agent is removed from this Host")
	return nil
}

// stopChild stops an engine the Agent runs as a child process, from its
// PID file, when that process still runs the engine binary it names.
func stopChild(stateDir string) error {
	b, err := os.ReadFile(filepath.Join(stateDir, "engine.pid"))
	if err != nil {
		return nil
	}
	var rec struct {
		PID    int    `json:"pid"`
		Binary string `json:"binary"`
	}
	if json.Unmarshal(b, &rec) != nil || rec.PID <= 1 {
		return nil
	}
	// As the Agent checks before it takes an engine over: the process runs
	// the binary the file names, which is one the Agent installed.
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", rec.PID))
	if err != nil {
		return nil // gone
	}
	args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
	if args[0] != rec.Binary || !strings.HasPrefix(rec.Binary, filepath.Clean(stateDir)+"/") {
		return nil // the PID is another process's now
	}
	syscall.Kill(-rec.PID, syscall.SIGTERM)
	for range 50 {
		if syscall.Kill(rec.PID, 0) != nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return syscall.Kill(-rec.PID, syscall.SIGKILL)
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}
