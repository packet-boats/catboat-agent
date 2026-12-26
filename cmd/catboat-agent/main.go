// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// catboat-agent runs on each managed Host. It enrolls once with a one-time
// token, then keeps an outbound mTLS stream to the control plane and drives
// the engine, Chantey.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // billing time zones also in minimal containers

	"github.com/packet-boats/catboat-agent/internal/clock"
	"github.com/packet-boats/catboat-agent/internal/control"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
	"github.com/packet-boats/catboat-agent/internal/enroll"
	"github.com/packet-boats/catboat-agent/internal/facts"
	"github.com/packet-boats/catboat-agent/internal/selfupdate"
	"github.com/packet-boats/catboat-agent/internal/selinux"
	"github.com/packet-boats/catboat-agent/internal/uninstall"
	"github.com/packet-boats/catboat-agent/internal/usage"
	"github.com/packet-boats/catboat-agent/manifest"
)

// Set at build time with -ldflags "-X main.version=... -X main.trustedManifestKeys=...".
// Release builds carry the Packet Boats manifest key; development builds the
// development key. There is no flag to add a key at run time.
var (
	version             = "0.0.0-dev"
	trustedManifestKeys = ""
)

const (
	defaultStateDir   = "/var/lib/catboat-agent"
	defaultEngineUser = "chantey"
)

// removedNote is what the Agent of a removed Host logs before it stops. It
// names the Agent by its full path: a root shell from sudo -i on Rocky Linux
// and AlmaLinux has no /usr/local/bin in its PATH.
var removedNote = "this Host was removed from Catboat and the Agent does not start again; run " + uninstall.Binary + " uninstall as root to remove it"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch os.Args[1] {
	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ExitOnError)
		server := fs.String("server", "", "control plane Agent address, host:port")
		serverName := fs.String("server-name", "", "TLS name of the control plane (default: host of --server)")
		token := fs.String("token", "", "one-time enrollment token")
		ca := fs.String("ca-sha256", "", "SHA-256 fingerprint of the control plane CA")
		dir := fs.String("state-dir", defaultStateDir, "state directory")
		src := fs.String("source-address", "", "local address to connect from (optional)")
		fs.Parse(os.Args[2:])
		if *server == "" || *token == "" || *ca == "" {
			fmt.Fprintln(os.Stderr, "enroll needs --server, --token and --ca-sha256")
			os.Exit(2)
		}
		if note := supportNote(); note != "" {
			fmt.Fprintln(os.Stderr, note)
		}
		// The Agent's own systemd unit keeps /etc read-only, so the engine's
		// user is created here, where enroll runs as root from a shell.
		if os.Geteuid() == 0 {
			if created, err := ensureUser(defaultEngineUser); err != nil {
				log.Warn("could not create the engine's system user; create it before starting the Agent", "user", defaultEngineUser, "err", err)
			} else if created {
				log.Info("created the engine's system user", "user", defaultEngineUser)
			}
		}
		e, err := enroll.Run(ctx, enroll.Options{
			Server: *server, ServerName: *serverName, Token: *token, CAFingerprint: *ca,
			StateDir: *dir, SourceAddress: *src, AgentVersion: version,
		})
		if err != nil {
			log.Error("enrollment failed", "err", err)
			os.Exit(1)
		}
		if e.HostName != "" {
			fmt.Printf("enrolled as %s: host %s, agent %s\n", e.HostName, e.HostID, e.AgentID)
		} else {
			fmt.Printf("enrolled: host %s, agent %s\n", e.HostID, e.AgentID)
		}
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		dir := fs.String("state-dir", defaultStateDir, "state directory")
		src := fs.String("source-address", os.Getenv(sourceAddressEnv), "local address to connect from and listen on (optional; default $"+sourceAddressEnv+")")
		meter := fs.String("meter-interfaces", "", "comma-separated interfaces metered as hop_interface (default: all but lo)")
		devClock := fs.String("dev-clock-file", "", "development only: file holding a clock offset such as +26h")
		devUsage := fs.Duration("dev-usage-interval", 0, "development only: how often usage is read and reported (default 10s)")
		devBeat := fs.Duration("dev-heartbeat-interval", 0, "development only: how often the Agent reports while connected (default 15s)")
		unit := fs.String("engine-systemd", "auto", "run the engine as a systemd unit of its own: yes, no, or auto (yes when systemd runs the system and the Agent runs as root)")
		engineUser := fs.String("engine-user", defaultEngineUser, "unprivileged user the engine runs as; enroll creates the default user")
		fs.Parse(os.Args[2:])
		// Before anything else: this binary may have to hand over to the
		// current release, or to the previous one when the current one is
		// on probation and failed.
		releases := &selfupdate.Releases{StateDir: *dir, Version: version, Log: log}
		if bin, err := releases.Launch(); err != nil {
			log.Error("could not check the Agent's releases", "err", err)
		} else if bin != "" {
			log.Info("handing over to another Agent release", "binary", bin)
			handOver(log, bin)
		}
		if err := checkSourceAddress(*src); err != nil {
			log.Error("bad source address", "err", err)
			os.Exit(2)
		}
		var engineSystemd bool
		switch *unit {
		case "yes":
			engineSystemd = true
		case "no":
		case "auto":
			engineSystemd = systemdBooted() && os.Geteuid() == 0
			if v := singbox.SystemdVersion(); engineSystemd && v > 0 && v < singbox.MinSystemd {
				log.Warn("this systemd is too old to run the engine as a unit; it runs as a child process",
					"systemd", v, "needs", singbox.MinSystemd)
				engineSystemd = false
			}
		default:
			log.Error("--engine-systemd must be yes, no or auto")
			os.Exit(2)
		}
		if !engineSystemd && os.Geteuid() != 0 {
			// Only root can start a child process as another user.
			*engineUser = ""
		} else if _, err := user.Lookup(*engineUser); err != nil {
			explicit := false
			fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "engine-user" })
			if explicit {
				log.Error("no such engine user", "user", *engineUser)
				os.Exit(2)
			}
			if _, err := ensureUser(*engineUser); err != nil {
				log.Warn("the engine runs as root: its system user is missing and could not be created here; run "+uninstall.Binary+" enroll as root, or create it with useradd --system (adduser -S on Alpine)",
					"user", *engineUser, "err", err)
				*engineUser = ""
			} else {
				log.Info("created the engine's system user", "user", *engineUser)
			}
		}
		if *devClock != "" {
			clock.UseOffsetFile(*devClock)
			log.Warn("development clock is on; business time follows the offset file", "file", *devClock)
		}
		if *devUsage > 0 {
			if *devUsage < time.Second || (24*time.Hour)%*devUsage != 0 {
				log.Error("--dev-usage-interval must be at least 1s and divide a day")
				os.Exit(2)
			}
			usage.Interval = *devUsage
			log.Warn("development usage interval is on", "interval", *devUsage)
		}
		if *devBeat > 0 {
			control.HeartbeatInterval = max(*devBeat, time.Second)
			log.Warn("development heartbeat interval is on", "interval", control.HeartbeatInterval)
		}
		keys, err := manifest.ParsePublicKeys(trustedManifestKeys)
		if err != nil {
			log.Error("bad built-in manifest keys", "err", err)
			os.Exit(1)
		}
		a := &control.Agent{StateDir: *dir, Version: version, SourceAddress: *src, TrustedKeys: keys, Log: log,
			ChaosUsage: os.Getenv("CATBOAT_LAB_CHAOS") == "usage", EngineSystemd: engineSystemd, EngineUser: *engineUser,
			Releases: releases}
		if *meter != "" {
			a.MeterInterfaces = strings.Split(*meter, ",")
		}
		err = a.Run(ctx)
		var h *control.HandOver
		if errors.As(err, &h) {
			// The engine keeps running; the release handed over to adopts it.
			log.Info("handing over to another Agent release", "reason", h.Reason)
			stop()
			handOver(log, h.Binary)
		}
		if errors.Is(err, control.ErrDecommissioned) {
			log.Warn(removedNote)
			// A service manager would start the Agent again as soon as
			// it exits, so it stops the service and waits to be stopped,
			// for a minute at most.
			if stopService(log) {
				select {
				case <-ctx.Done():
				case <-time.After(time.Minute):
					log.Warn("the service did not stop the Agent; exiting")
				}
			}
			return
		} else if err != nil {
			log.Error("agent stopped", "err", err)
			os.Exit(1)
		}
	case "uninstall":
		fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
		dir := fs.String("state-dir", defaultStateDir, "state directory")
		force := fs.Bool("force", false, "remove the Agent from a Host that is still in Catboat; Catboat then sees it offline")
		fs.Parse(os.Args[2:])
		if os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "uninstall must run as root")
			os.Exit(2)
		}
		err := uninstall.Run(uninstall.Options{StateDir: *dir, Marker: control.Marker, EngineUser: defaultEngineUser, Force: *force,
			Init: facts.InitSystem(), Out: os.Stdout, Run: run})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "diagnose":
		fs := flag.NewFlagSet("diagnose", flag.ExitOnError)
		dir := fs.String("state-dir", defaultStateDir, "state directory")
		out := fs.String("output", "", "file to write; it must not exist (default: catboat-agent-diagnose-<time>.jsonl here)")
		md := fs.Bool("markdown", false, "also write a Markdown summary, with .md in place of .jsonl")
		network := fs.Bool("network", false, "also check DNS, TCP and TLS from this Host to the control plane")
		showIPs := fs.Bool("show-ips", false, "keep IP addresses instead of numbering them")
		fs.Parse(os.Args[2:])
		if os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "diagnose must run as root: it reads the Agent's state directory")
			os.Exit(2)
		}
		os.Exit(diagnoseHost(ctx, *dir, *out, *md, *network, *showIPs))
	case "version":
		fmt.Println(version)
	default:
		printUsage()
		os.Exit(2)
	}
}

// handOver replaces this process with another release of the Agent, run
// with the same arguments, so that the service manager sees the same
// process. It returns only when that fails, by exiting: the service then
// starts the current release.
func handOver(log *slog.Logger, bin string) {
	// The release is under the state directory, whose files a relabel of
	// the system gives the type of state.
	if err := selinux.LabelProgram(bin); err != nil {
		log.Warn("could not give the Agent release SELinux's type for programs", "binary", bin, "err", err)
	}
	args := append([]string{bin}, os.Args[1:]...)
	env := append(os.Environ(), selfupdate.ExecEnv+"=1")
	err := syscall.Exec(bin, args, env)
	log.Error("could not start the other Agent release; exiting so that the service starts the current one", "binary", bin, "err", err)
	os.Exit(1)
}

// ensureUser creates name as a system user without a home or login shell
// unless it exists, and reports whether it created it. It uses useradd, or
// BusyBox's addgroup and adduser where there is no useradd, as on Alpine.
func ensureUser(name string) (bool, error) {
	if _, err := user.Lookup(name); err == nil {
		return false, nil
	}
	_, groupErr := user.LookupGroup(name) // a group left behind by an earlier userdel is reused
	if _, err := exec.LookPath("useradd"); err != nil {
		if groupErr != nil {
			if err := run("addgroup", "-S", name); err != nil {
				return false, err
			}
		}
		err := run("adduser", "-S", "-D", "-H", "-h", "/nonexistent", "-s", "/sbin/nologin", "-G", name, name)
		return err == nil, err
	}
	group := "--user-group"
	if groupErr == nil {
		group = "--gid=" + name
	}
	err := run("useradd", "--system", group, "--no-create-home",
		"--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", name)
	return err == nil, err
}

// run runs a command and returns its output as the error when it fails.
func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		if len(out) == 0 {
			return fmt.Errorf("%s: %w", name, err)
		}
		return fmt.Errorf("%s: %s", name, strings.TrimSpace(string(out)))
	}
	return nil
}

// stopService stops and disables the service that runs the Agent, without
// waiting for it, and reports whether it asked one to: systemd's unit, or
// OpenRC's supervise-daemon. Run any other way, or when the service can't
// be stopped, the Agent just exits.
func stopService(log *slog.Logger) bool {
	switch {
	// Anything a unit starts inherits INVOCATION_ID, such as a CI runner's
	// jobs, so the Agent must also have been started by systemd itself.
	case os.Getenv("INVOCATION_ID") != "" && parentIs("systemd"):
		unit := ownUnit()
		if unit == "" {
			return false
		}
		if err := stopUnit(unit); err != nil {
			log.Error("could not stop and disable the Agent's unit; run systemctl disable --now "+unit+" as root", "unit", unit, "err", err)
			return false
		}
		log.Info("disabled the Agent's unit and asked systemd to stop it", "unit", unit)
		return true
	case facts.InitSystem() == "openrc" && parentIs("supervise-daemon"):
		svc := cmp.Or(os.Getenv("RC_SVCNAME"), "catboat-agent")
		if err := run("rc-update", "del", svc, "default"); err != nil {
			log.Warn("could not take the service out of the default runlevel", "service", svc, "err", err)
		}
		// Stopping the service waits for this process to exit, so it runs
		// in a session of its own and the Agent does not wait for it.
		cmd := exec.Command("rc-service", svc, "stop")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			log.Error("could not stop the Agent's service; stop it by hand", "service", svc, "err", err)
			return false
		}
		return true
	}
	return false
}

// systemctl is the command stopUnit runs; tests replace it.
var systemctl = "systemctl"

// stopUnit disables unit and asks systemd to stop it, without waiting for
// the stop. Stopping the unit sends SIGTERM to every process in it, and so
// to systemctl itself when it has not exited yet: a systemctl that SIGTERM
// or SIGKILL ended has queued the stop, which is under way. Its output is
// then only its report of the disable, and is not an error.
func stopUnit(unit string) error {
	if out, err := exec.Command(systemctl, "disable", unit).CombinedOutput(); err != nil {
		return commandError("systemctl disable", out, err)
	}
	out, err := exec.Command(systemctl, "stop", "--no-block", unit).CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() &&
			(ws.Signal() == syscall.SIGTERM || ws.Signal() == syscall.SIGKILL) {
			return nil
		}
	}
	if err != nil {
		return commandError("systemctl stop", out, err)
	}
	return nil
}

// commandError is a failed command's error with its exit status and, when
// there is any, its output.
func commandError(name string, out []byte, err error) error {
	if o := strings.TrimSpace(string(out)); o != "" {
		return fmt.Errorf("%s: %w: %s", name, err, o)
	}
	return fmt.Errorf("%s: %w", name, err)
}

// ownUnit is the systemd service that runs this process, from its cgroup:
// the unified hierarchy, or systemd's own one under cgroup v1. It is ""
// when the process is in no service.
func ownUnit() string {
	b, _ := os.ReadFile("/proc/self/cgroup")
	return unitFromCgroup(string(b))
}

func unitFromCgroup(s string) string {
	for _, line := range strings.Split(s, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 || !((parts[0] == "0" && parts[1] == "") || parts[1] == "name=systemd") {
			continue
		}
		if u := path.Base(parts[2]); strings.HasSuffix(u, ".service") {
			return u
		}
	}
	return ""
}

func parentIs(name string) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", os.Getppid()))
	return err == nil && strings.TrimSpace(string(b)) == name
}

// systemdBooted reports whether systemd runs the system, as sd_booted does.
func systemdBooted() bool { return facts.InitSystem() == "systemd" }

// supportNote is what enroll says on a system without systemd, which the
// Agent still runs on: Alpine is best effort, others are not supported.
func supportNote() string {
	if systemdBooted() {
		return ""
	}
	if id, _ := facts.Distro(); id == "alpine" {
		return `note: Alpine Linux is supported as best effort. It is not tested for every
release, and the engine runs without systemd's read-only system and its
other sandboxing. The Agent runs under OpenRC, with the service and the
log rotation that the README shows.`
	}
	return `warning: this system does not run systemd. The Agent supports systemd
systems, and Alpine Linux with OpenRC as best effort; this one is not
supported. The Agent runs the engine as a child process.`
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "usage: catboat-agent enroll|run|diagnose|uninstall|version [flags]")
}

// sourceAddressEnv pins the address the Agent and the engine connect from
// and listen on, for a Host with more than one address: the next hop on a
// route accepts this Host's links only from the addresses the control plane
// knows for it. The systemd unit reads it from /etc/catboat/agent.env, the
// OpenRC service from /etc/conf.d/catboat-agent.
const sourceAddressEnv = "CATBOAT_AGENT_SOURCE_ADDRESS"

// checkSourceAddress fails when a pinned source address is not an IP
// address on this Host, as an address behind NAT is not: binding to it would
// fail on every connection.
func checkSourceAddress(a string) error {
	if a == "" {
		return nil
	}
	ip, err := netip.ParseAddr(a)
	if err != nil {
		return fmt.Errorf("%q is not an IP address", a)
	}
	l, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		return fmt.Errorf("%s is not an address of this Host (behind NAT, leave %s unset and set the Host's address on the control plane instead): %w", a, sourceAddressEnv, err)
	}
	return l.Close()
}
