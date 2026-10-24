// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// catboat-agent runs on each managed Host. It enrolls once with a one-time
// token, then keeps an outbound mTLS stream to the control plane and drives
// the engine, Chantey.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // billing time zones also in minimal containers

	"github.com/packet-boats/catboat-agent/internal/clock"
	"github.com/packet-boats/catboat-agent/internal/control"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
	"github.com/packet-boats/catboat-agent/internal/enroll"
	"github.com/packet-boats/catboat-agent/internal/facts"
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
		src := fs.String("source-address", "", "local address to connect from (optional)")
		meter := fs.String("meter-interfaces", "", "comma-separated interfaces metered as hop_interface (default: all but lo)")
		devClock := fs.String("dev-clock-file", "", "development only: file holding a clock offset such as +26h")
		devUsage := fs.Duration("dev-usage-interval", 0, "development only: how often usage is read and reported (default 10s)")
		devBeat := fs.Duration("dev-heartbeat-interval", 0, "development only: how often the Agent reports while connected (default 15s)")
		unit := fs.String("engine-systemd", "auto", "run the engine as a systemd unit of its own: yes, no, or auto (yes when systemd runs the system and the Agent runs as root)")
		engineUser := fs.String("engine-user", defaultEngineUser, "unprivileged user the engine runs as; enroll creates the default user")
		fs.Parse(os.Args[2:])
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
				log.Warn("the engine runs as root: its system user is missing and could not be created here; run catboat-agent enroll as root, or create it with useradd --system (adduser -S on Alpine)",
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
			ChaosUsage: os.Getenv("CATBOAT_LAB_CHAOS") == "usage", EngineSystemd: engineSystemd, EngineUser: *engineUser}
		if *meter != "" {
			a.MeterInterfaces = strings.Split(*meter, ",")
		}
		if err := a.Run(ctx); err != nil {
			log.Error("agent stopped", "err", err)
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
	default:
		printUsage()
		os.Exit(2)
	}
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
	fmt.Fprintln(os.Stderr, "usage: catboat-agent enroll|run|version [flags]")
}
