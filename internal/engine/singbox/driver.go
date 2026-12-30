// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package singbox drives the engine, Chantey, a sing-box built with Packet
// Boats' patches: install from the signed manifest, check, run, switch
// releases atomically and roll back to last-known-good.
package singbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/packet-boats/catboat-agent/internal/portowner"
	"github.com/packet-boats/catboat-agent/internal/selinux"
	"github.com/packet-boats/catboat-agent/internal/state"
)

// ManagedInbound and PathCheck mirror the protocol messages so that a release
// can be restored after an Agent restart without the control plane.
type ManagedInbound struct {
	InboundTag      string            `json:"inbound_tag"`
	SSMPath         string            `json:"ssm_path"`
	SSMPort         uint32            `json:"ssm_port"`
	Users           map[string]string `json:"users"` // engine user -> its credential on this inbound, the SSM uPSK
	RouteInstanceID string            `json:"route_instance_id,omitempty"`
	Ingress         bool              `json:"ingress,omitempty"`
	// Routes makes the inbound a shared listener: route instance -> the
	// tag its rules match. Its engine users are named
	// "<credential ID>@<route instance ID>" and carry their route's tag.
	Routes map[string]string `json:"routes,omitempty"`
	// SingleKey is a Shadowsocks 2022 listener that holds one user.
	SingleKey bool `json:"single_key,omitempty"`
}

func (in ManagedInbound) ssm() SSM { return SSM{Port: in.SSMPort, Path: in.SSMPath} }

// Listener says whether the inbound is a shared listener.
func (in ManagedInbound) Listener() bool { return len(in.Routes) > 0 }

// ListenerUserName is a device's engine user for one route on a shared
// listener. Credential and route instance IDs never hold "@".
func ListenerUserName(name, route string) string { return name + "@" + route }

// SplitUser splits an engine user into the name before its route and the
// route instance, which only users on shared listeners have.
func SplitUser(user string) (name, route string) {
	name, route, _ = strings.Cut(user, "@")
	return name, route
}

// Route is the route instance an engine user's connections belong to.
func (in ManagedInbound) Route(user string) string {
	if !in.Listener() {
		return in.RouteInstanceID
	}
	_, r := SplitUser(user)
	return r
}

// Tags are the inbound tags its connections carry: its own, and on a shared
// listener each route's once the user has logged in.
func (in ManagedInbound) Tags() []string {
	tags := []string{in.InboundTag}
	for _, t := range in.Routes {
		tags = append(tags, t)
	}
	return tags
}

// Hooks lets the Agent's metering and local policy take part in every change
// to the SSM user lists: the adds after every engine start, removals (final
// snapshot first) and re-adds, which reset a user's counters. The driver
// calls them while it holds the SSM lock, so they must not call WithSSM or
// Resync.
type Hooks interface {
	// Effective splits the users the control plane wants on an inbound by
	// the Agent's local policy: allowed may connect; held (fail-closed) may
	// not, but keep the connections they have. The others (expired, over
	// their budget) are removed and their connections closed.
	Effective(in ManagedInbound, users map[string]string) (allowed, held map[string]string)
	// BeforeAdd runs before a user is added: the add starts a new counter
	// generation.
	BeforeAdd(in ManagedInbound, name string)
	// BeforeRemove runs before a user is deleted, to take its final snapshot;
	// deleting a user discards its counters.
	BeforeRemove(ctx context.Context, v View, in ManagedInbound, name string)
	// AfterRemove runs after a user is deleted, to close its open
	// connections; the SSM delete does not close them.
	AfterRemove(ctx context.Context, v View, in ManagedInbound, name string)
	// BeforeStop runs before a planned stop or restart of the engine and
	// before the Agent exits, to take final snapshots.
	BeforeStop(ctx context.Context, v View)
	// Started runs once an engine is up and its users are back.
	Started(v View)
}

// View is what is running, as the hooks and WithSSM see it.
type View struct {
	Release   *Release
	StartedAt int64 // GetStartedAt in Unix milliseconds
	API       API
	HasAPI    bool
}

type noHooks struct{}

func (noHooks) Effective(_ ManagedInbound, u map[string]string) (map[string]string, map[string]string) {
	return u, nil
}
func (noHooks) BeforeAdd(ManagedInbound, string)                           {}
func (noHooks) BeforeRemove(context.Context, View, ManagedInbound, string) {}
func (noHooks) AfterRemove(context.Context, View, ManagedInbound, string)  {}
func (noHooks) BeforeStop(context.Context, View)                           {}
func (noHooks) Started(View)                                               {}

type PathCheck struct {
	RouteInstanceID     string `json:"route_instance_id"`
	SocksAddress        string `json:"socks_address"`
	SocksUsername       string `json:"socks_username"`
	SocksPassword       string `json:"socks_password"`
	EchoURL             string `json:"echo_url"`
	ExpectEgressAddress string `json:"expect_egress_address"`
}

// FallbackGuard is a loopback inbound through which a VLESS + REALITY
// entry hands connections that fail authentication to its site; the Agent
// closes any of them that moves more than MaxConnectionBytes.
type FallbackGuard struct {
	InboundTag         string `json:"inbound_tag"`
	RouteInstanceID    string `json:"route_instance_id"`
	MaxConnectionBytes uint64 `json:"max_connection_bytes"`
}

// Release is one prepared revision. meta.json holds secrets and is 0600.
type Release struct {
	Revision        uint64           `json:"revision"`
	ConfigDigest    string           `json:"config_digest"`
	EngineVersion   string           `json:"engine_version"`
	ManagedInbounds []ManagedInbound `json:"managed_inbounds"`
	PathChecks      []PathCheck      `json:"path_checks"`
	FallbackGuards  []FallbackGuard  `json:"fallback_guards,omitempty"`
	// TakeOverUnit is the systemd service the release may take over, see
	// takeover.go.
	TakeOverUnit string `json:"take_over_unit,omitempty"`
}

// StepError carries a stable error code for the control plane.
type StepError struct {
	Code       string
	Detail     string
	RolledBack bool
}

func (e *StepError) Error() string { return e.Code + ": " + e.Detail }

type Driver struct {
	StateDir string
	Log      *slog.Logger
	Hooks    Hooks
	// Unit, when set, is the systemd unit the engine runs as, for example
	// "chantey@3f2a9c1e.service". It is started with systemd-run, so the
	// engine has a cgroup of its own and stopping or restarting the Agent's
	// unit leaves it running. Empty runs the engine as a child process in a
	// process group of its own.
	Unit string
	// User is the unprivileged user the engine runs as, as a unit or as a
	// child process. The Agent lets it through the state directory to the
	// configuration it runs and the engine binary, and to nothing else
	// there. Empty runs the engine as root (as a unit, in the same sandbox).
	User string

	// ssmMu is held while users are added or removed and while counters are
	// read, so a reading always belongs to the generation it is filed under.
	ssmMu sync.Mutex

	// certMu is held while certificate files are made, installed, listed
	// or removed. pending holds the certificates made, kept or installed
	// that no committed configuration named yet, with when that last
	// happened; RemoveCertificates leaves them for a while.
	certMu  sync.Mutex
	pending map[string]time.Time

	mu        sync.Mutex
	cmd       *exec.Cmd
	adopted   int // engine left running by an earlier Agent process
	exited    chan struct{}
	running   *Release
	startedAt int64
	stopping  bool
	// ready is set once the engine has finished starting. An exit before
	// that is for the code starting it to handle, not for the watcher.
	ready bool
	// gen counts starts, adoptions and stops, so a restart after an exit can
	// tell that something else has changed the engine since.
	gen uint64

	// OnTakeover is told how each take-over ended.
	OnTakeover func(TakeoverResult)
	// toMu is held while a take-over starts, settles or reverts; toTimer
	// reverts the pending one when its window runs out.
	toMu    sync.Mutex
	toTimer *time.Timer
	// keptMu is held while services that were taken over are kept from
	// starting or let go.
	keptMu sync.Mutex
}

func (d *Driver) logger() *slog.Logger {
	if d.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return d.Log
}

func (d *Driver) hooks() Hooks {
	if d.Hooks == nil {
		return noHooks{}
	}
	return d.Hooks
}

func (d *Driver) releasesDir() string { return filepath.Join(d.StateDir, "releases") }
func (d *Driver) currentLink() string { return filepath.Join(d.StateDir, "current") }
func (d *Driver) lkgLink() string     { return filepath.Join(d.StateDir, "lkg") }
func (d *Driver) usersFile() string   { return filepath.Join(d.StateDir, "users.json") }
func (d *Driver) pidFile() string     { return filepath.Join(d.StateDir, "engine.pid") }
func (d *Driver) engineLog() string   { return filepath.Join(d.StateDir, "engine.log") }

func releaseName(rev uint64, digest string) string {
	if len(digest) > 12 {
		digest = digest[:12]
	}
	return fmt.Sprintf("%d-%s", rev, digest)
}

// Prepare writes a read-only release directory and runs "chantey check" with
// the target engine version. Nothing that is running changes.
func (d *Driver) Prepare(ctx context.Context, rel Release, config []byte) error {
	sum := sha256.Sum256(config)
	if got := hex.EncodeToString(sum[:]); got != rel.ConfigDigest {
		return &StepError{Code: "config_digest_mismatch", Detail: "config does not match its digest"}
	}
	if _, ok := d.installedSum(rel.EngineVersion); !ok {
		return &StepError{Code: "engine_not_installed", Detail: "chantey " + rel.EngineVersion + " is not installed"}
	}
	dir := filepath.Join(d.releasesDir(), releaseName(rel.Revision, rel.ConfigDigest))
	if _, err := os.Stat(filepath.Join(dir, "meta.json")); err == nil {
		// Same revision and digest prepared before: Prepare is idempotent.
		return d.check(ctx, rel.EngineVersion, filepath.Join(dir, "config.json"))
	}
	tmp := dir + ".tmp"
	os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "config.json"), config, 0o600); err != nil {
		return err
	}
	if err := state.WriteJSON(filepath.Join(tmp, "meta.json"), rel, 0o600); err != nil {
		return err
	}
	if err := d.check(ctx, rel.EngineVersion, filepath.Join(tmp, "config.json")); err != nil {
		os.RemoveAll(tmp)
		return err
	}
	if _, err := d.checkPorts(config, rel.TakeOverUnit); err != nil {
		os.RemoveAll(tmp)
		return err
	}
	os.RemoveAll(dir)
	return os.Rename(tmp, dir)
}

func (d *Driver) check(ctx context.Context, version, path string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// From the state directory, as the engine runs: configurations name
	// certificate files by paths relative to it.
	out, err := exec.CommandContext(ctx, d.binary(version), "check", "-c", path, "-D", d.StateDir).CombinedOutput()
	if err != nil {
		return &StepError{Code: "engine_check_failed", Detail: sanitize(string(out))}
	}
	return nil
}

// checkPorts makes sure every address the new config listens on, on each
// transport, is either free or held by the running engine (which will
// release it on switch). A port the engine holds counts as held whatever
// address it listens on: the wildcard and a specific address on the same
// port conflict, and the restart frees both. TCP and UDP are apart, so a
// TCP and a UDP listener can share a port number. A port held by the
// service a release may take over counts as free; that service must hold
// one. Otherwise a busy port fails with port_in_use, naming the processes
// that hold it and their services. It returns the ports the service holds.
func (d *Driver) checkPorts(config []byte, takeOver string) ([]string, error) {
	busy := d.busyPorts(config)
	var held []string
	if takeOver != "" {
		var err error
		if held, err = takeoverPorts(takeOver, busy); err != nil {
			return nil, err
		}
	}
	var lines []string
	for _, a := range busy {
		if takeOver != "" && len(a.holders) > 0 && !slices.ContainsFunc(a.holders, func(o portowner.Owner) bool { return o.Unit != takeOver }) {
			continue
		}
		if len(a.holders) == 0 {
			lines = append(lines, a.String()+" another process")
		}
		for _, o := range a.holders {
			lines = append(lines, a.String()+" "+o.String())
		}
	}
	if len(lines) > 0 {
		return nil, &StepError{Code: "port_in_use", Detail: strings.Join(lines, "\n")}
	}
	return held, nil
}

// busyPorts are the addresses of config that the running engine does not
// hold and that can't be bound now, with the processes holding them.
func (d *Driver) busyPorts(config []byte) []listenAddr {
	d.mu.Lock()
	held := map[string]bool{}
	var enginePID int
	if d.running != nil {
		if b, err := os.ReadFile(filepath.Join(d.currentLink(), "config.json")); err == nil {
			for _, a := range configAddrs(b) {
				held[a.Proto+" "+portOf(a.Addr)] = true
			}
		}
		enginePID = d.adopted
		if d.cmd != nil && d.cmd.Process != nil {
			enginePID = d.cmd.Process.Pid
		}
	}
	d.mu.Unlock()
	var busy []listenAddr
	seen := map[string]bool{}
	for _, a := range configAddrs(config) {
		if held[a.Proto+" "+portOf(a.Addr)] || seen[a.String()] {
			continue
		}
		seen[a.String()] = true
		var err error
		if a.Proto == "tcp" {
			var l net.Listener
			if l, err = net.Listen("tcp", a.Addr); err == nil {
				l.Close()
			}
		} else {
			var l net.PacketConn
			if l, err = net.ListenPacket("udp", a.Addr); err == nil {
				l.Close()
			}
		}
		if err == nil {
			continue
		}
		port, _ := strconv.Atoi(portOf(a.Addr))
		for _, o := range portHolders(a.Proto, port) {
			if o.PID != enginePID {
				a.holders = append(a.holders, o)
			}
		}
		busy = append(busy, a)
	}
	return busy
}

// Activate switches "current" to the prepared release and restarts the engine.
// If the new release does not come up, the Agent restores last-known-good on
// its own and says so.
func (d *Driver) Activate(ctx context.Context, rev uint64, digest string) error {
	dir := filepath.Join(d.releasesDir(), releaseName(rev, digest))
	rel, err := readRelease(dir)
	if err != nil {
		return &StepError{Code: "not_prepared", Detail: fmt.Sprintf("revision %d is not prepared", rev)}
	}
	if rel.TakeOverUnit != "" {
		// Checked again: the ports may have changed hands since Prepare.
		b, err := os.ReadFile(filepath.Join(dir, "config.json"))
		if err != nil {
			return err
		}
		ports, err := d.checkPorts(b, rel.TakeOverUnit)
		if err != nil {
			return err
		}
		if err := d.beginTakeover(ctx, rel, ports); err != nil {
			return err
		}
	}
	if err := swapLink(d.currentLink(), dir); err != nil {
		if rel.TakeOverUnit != "" {
			d.revertTakeover(ctx, rel.Revision, "engine_start_failed", false)
		}
		return err
	}
	users := usersOf(rel)
	if err := d.saveUsers(users); err != nil {
		return err
	}
	if err := d.restart(ctx, rel, users); err != nil {
		d.Log.Warn("new release failed to start, restoring last-known-good", "revision", rev, "err", err)
		rbErr := d.restoreLKG(ctx)
		se := &StepError{Code: "engine_start_failed", Detail: err.Error(), RolledBack: rbErr == nil}
		if rbErr != nil {
			se.Detail += "; restoring last-known-good also failed: " + rbErr.Error()
		}
		if rel.TakeOverUnit != "" {
			if _, toErr := d.revertTakeover(ctx, rel.Revision, "engine_start_failed", false); toErr != nil {
				se.Detail += "; starting " + rel.TakeOverUnit + " again failed: " + toErr.Error()
			} else {
				se.Detail += "; " + rel.TakeOverUnit + " started again"
			}
		}
		return se
	}
	return nil
}

// Commit marks the running release as last-known-good.
func (d *Driver) Commit(rev uint64) error {
	d.mu.Lock()
	running := d.running
	d.mu.Unlock()
	if running == nil || running.Revision != rev {
		return &StepError{Code: "not_running", Detail: fmt.Sprintf("revision %d is not running", rev)}
	}
	d.settleTakeover(rev)
	dir := filepath.Join(d.releasesDir(), releaseName(running.Revision, running.ConfigDigest))
	if err := swapLink(d.lkgLink(), dir); err != nil {
		return err
	}
	// Last-known-good keeps the certificates it names from now on.
	if ids, err := releaseCertificates(dir); err == nil {
		d.certMu.Lock()
		for id := range ids {
			delete(d.pending, id)
		}
		d.certMu.Unlock()
	} else {
		d.logger().Warn("could not read the certificates last-known-good names", "err", err)
	}
	d.syncKeptStopped(context.Background())
	d.prune(dir)
	return nil
}

// Rollback restores last-known-good, and starts a service the running
// release took over again.
func (d *Driver) Rollback(ctx context.Context) error {
	if rel, _, _ := d.Running(); rel != nil && rel.TakeOverUnit != "" {
		if pending, err := d.revertTakeover(ctx, rel.Revision, "rolled_back", true); pending {
			return err
		}
	}
	err := d.restoreLKG(ctx)
	d.syncKeptStopped(ctx)
	return err
}

func (d *Driver) restoreLKG(ctx context.Context) error {
	target, err := os.Readlink(d.lkgLink())
	if err != nil {
		// No last-known-good yet: the Host had nothing running before.
		d.stop()
		os.Remove(d.currentLink())
		d.mu.Lock()
		d.running = nil
		d.mu.Unlock()
		return nil
	}
	rel, err := readRelease(target)
	if err != nil {
		return err
	}
	if err := swapLink(d.currentLink(), target); err != nil {
		return err
	}
	// The users of last-known-good are those it was prepared with; users
	// added or removed since then are in the users file. Inbound tags are
	// stable per route, so the newer set wins for every inbound both have.
	users := usersOf(rel)
	if cur, err := d.loadUsers(); err == nil {
		for tag := range users {
			if u, ok := cur[tag]; ok {
				users[tag] = u
			}
		}
	}
	if err := d.saveUsers(users); err != nil {
		return err
	}
	return d.restart(ctx, rel, users)
}

// Resume continues whatever "current" points to after an Agent restart. An
// engine that kept running while the Agent was down is adopted, not
// restarted: its counters and GetStartedAt stay, so usage continues in the
// same epoch and nobody is disconnected.
func (d *Driver) Resume(ctx context.Context) error {
	target, err := os.Readlink(d.currentLink())
	if err != nil {
		return nil
	}
	rel, err := readRelease(target)
	if err != nil {
		return err
	}
	users, err := d.loadUsers()
	if err != nil {
		users = usersOf(rel)
	}
	if d.User != "" {
		// Certificate directories an earlier Agent made can't be watched;
		// a restart below sets them anyway, an adopted engine sees them at
		// its next start.
		if gid, err := lookupGID(d.User); err == nil {
			if err := d.shareCertificateDirs(gid); err != nil {
				d.Log.Warn("could not let the engine watch the certificate directories", "err", err)
			}
		}
	}
	// A reboot dropped what keeps a service that was taken over from
	// starting: back before the engine starts.
	d.syncKeptStopped(ctx)
	defer d.resumeTakeover(ctx)
	if pid := d.survivor(rel); pid > 0 {
		if err := d.adopt(ctx, rel, pid, users); err == nil {
			return nil
		} else {
			d.Log.Warn("could not adopt the running engine; restarting it", "pid", pid, "err", err)
		}
	}
	return d.restart(ctx, rel, users)
}

type pidRecord struct {
	PID    int    `json:"pid"`
	Binary string `json:"binary"`
}

// survivor returns the PID of an engine started by an earlier Agent process
// for this release, if it is still alive.
func (d *Driver) survivor(rel *Release) int {
	var rec pidRecord
	if state.ReadJSON(d.pidFile(), &rec) != nil || rec.PID <= 0 {
		return 0
	}
	if syscall.Kill(rec.PID, 0) != nil {
		return 0
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", rec.PID))
	if err != nil {
		return 0
	}
	args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
	if len(args) == 0 || args[0] != d.binary(rel.EngineVersion) || rec.Binary != args[0] {
		return 0
	}
	return rec.PID
}

func (d *Driver) adopt(ctx context.Context, rel *Release, pid int, users map[string]map[string]string) error {
	d.ssmMu.Lock()
	defer d.ssmMu.Unlock()
	exited := make(chan struct{})
	d.mu.Lock()
	d.cmd, d.adopted, d.exited, d.running, d.stopping, d.startedAt = nil, pid, exited, rel, false, 0
	d.ready = false
	d.gen++
	d.mu.Unlock()
	go d.watch(pid, exited)
	if err := d.waitReady(ctx, rel, exited); err != nil {
		return err
	}
	if api, ok := apiOf(filepath.Join(d.currentLink(), "config.json")); ok {
		at, err := api.StartedAt(ctx)
		if err != nil {
			return err
		}
		d.mu.Lock()
		d.startedAt = at
		d.mu.Unlock()
	}
	v := d.view()
	for _, in := range rel.ManagedInbounds {
		if err := d.syncInbound(ctx, v, in, users[in.InboundTag]); err != nil {
			return err
		}
	}
	if !d.markReady(exited) {
		return errors.New("adopted engine exited")
	}
	d.Log.Info("adopted the running engine", "pid", pid, "revision", rel.Revision)
	d.hooks().Started(v)
	return nil
}

// watch follows an adopted engine, which is not this process's child.
func (d *Driver) watch(pid int, exited chan struct{}) {
	for syscall.Kill(pid, 0) == nil && !reaped(pid) {
		time.Sleep(500 * time.Millisecond)
	}
	close(exited)
	d.mu.Lock()
	unexpected := d.adopted == pid && !d.stopping && d.ready
	rel, gen := d.running, d.gen
	d.mu.Unlock()
	if unexpected && rel != nil {
		d.restartAfterExit(rel, gen, errors.New("adopted engine exited"))
	}
}

// reaped reports whether pid was this process's child and has exited. An
// Agent that replaced itself with another release (exec) is still the
// parent of an engine started as a child process, which would otherwise
// stay a zombie that kill(pid, 0) finds alive.
func reaped(pid int) bool {
	var ws syscall.WaitStatus
	got, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
	return err == nil && got == pid
}

// Running returns the running release, if any.
func (d *Driver) Running() (*Release, int, int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	pid := d.adopted
	if d.cmd != nil && d.cmd.Process != nil {
		pid = d.cmd.Process.Pid
	}
	return d.running, pid, d.startedAt
}

// Check reports whether the engine serves the current release: it runs, and
// its API and every managed inbound's user API answer. With no release
// current there is nothing to check. An upgraded Agent runs it before it
// keeps the new release.
func (d *Driver) Check(ctx context.Context) error {
	if _, err := os.Readlink(d.currentLink()); err != nil {
		return nil
	}
	v := d.view()
	_, pid, _ := d.Running()
	if v.Release == nil || pid <= 0 {
		return errors.New("the engine does not run the current release")
	}
	if syscall.Kill(pid, 0) != nil {
		return fmt.Errorf("the engine process %d is gone", pid)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if v.HasAPI {
		if _, err := v.API.StartedAt(ctx); err != nil {
			return fmt.Errorf("the engine API does not answer: %w", err)
		}
	}
	for _, in := range v.Release.ManagedInbounds {
		if !in.ssm().Ready(ctx) {
			return fmt.Errorf("the user API of %s does not answer", in.InboundTag)
		}
	}
	return nil
}

func (d *Driver) view() View {
	d.mu.Lock()
	v := View{Release: d.running, StartedAt: d.startedAt}
	d.mu.Unlock()
	if v.Release != nil {
		v.API, v.HasAPI = apiOf(filepath.Join(d.currentLink(), "config.json"))
	}
	return v
}

// WithSSM runs fn with what is running while no user is added or removed.
func (d *Driver) WithSSM(fn func(v View) error) error {
	d.ssmMu.Lock()
	defer d.ssmMu.Unlock()
	return fn(d.view())
}

// Resync applies the current local policy to the running users, for example
// after a budget slice ran out or a device expired.
func (d *Driver) Resync(ctx context.Context) error {
	d.ssmMu.Lock()
	defer d.ssmMu.Unlock()
	v := d.view()
	if v.Release == nil {
		return nil
	}
	users, err := d.loadUsers()
	if err != nil {
		users = usersOf(v.Release)
	}
	_, err = d.syncInbounds(ctx, v, v.Release.ManagedInbounds, users)
	return err
}

// afterFailure is how long the inbounds after one that failed have together:
// with an engine that doesn't answer, each would hold up the Agent's other
// commands for as long as a request may take.
const afterFailure = 15 * time.Second

// syncInbounds runs syncInbound for each of the inbounds, with its users by
// tag. One that fails doesn't keep the others from theirs: a device that has
// to go leaves every inbound it can. It returns the tags of those that
// failed, and an error that names each. The caller holds ssmMu.
func (d *Driver) syncInbounds(ctx context.Context, v View, ins []ManagedInbound, users map[string]map[string]string) ([]string, error) {
	var failed []string
	var errs []error
	for _, in := range ins {
		err := d.syncInbound(ctx, v, in, users[in.InboundTag])
		if err == nil {
			continue
		}
		if len(errs) == 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, afterFailure)
			defer cancel()
		}
		failed = append(failed, in.InboundTag)
		errs = append(errs, fmt.Errorf("%s: %w", in.InboundTag, err))
	}
	return failed, errors.Join(errs...)
}

// holdTag is the route tag of a held user. No route rule names it, so the
// engine's last rule refuses what the user opens, new streams of an open
// session included, while its open connections go on and are still counted.
const holdTag = "catboat-hold"

// syncInbound makes an inbound's SSM users equal to those of users (name ->
// the credential SSM carries as the uPSK) that the local policy allows.
// Users already present with the same key are left alone, because re-adding
// a user resets its counters. Removal takes a final snapshot, deletes the
// user, then closes the user's open connections. The caller holds ssmMu.
//
// An engine user keeps its key for life. When a device's key changes, the
// new key is a new user (engineNames), and the user with the old key goes
// when that key's grace ends or, without one, at once. Its connections go
// with it, and so do its multiplexed sessions, in which a client could open
// streams for as long as it liked and which only the engine can close.
//
// On a shared listener every user carries its route's tag, and a user whose
// route is not on the listener is left out: without a tag it would match no
// route. The listener's users are removed before any is added, so a
// single-key listener can change device.
func (d *Driver) syncInbound(ctx context.Context, v View, in ManagedInbound, users map[string]string) error {
	h := d.hooks()
	want, held := h.Effective(in, users)
	ssm := in.ssm()
	have, err := ssm.Users(ctx)
	if err != nil {
		return err
	}
	present := map[string]SSMUser{}
	for _, u := range have {
		present[u.Username] = u
	}
	names := engineNames(present, want, held)
	want, held = renamed(want, names), renamed(held, names)
	tag := func(name string) (string, bool) {
		if !in.Listener() {
			return "", true
		}
		t, ok := in.Routes[in.Route(name)]
		return t, ok && t != ""
	}
	holding := d.hold(ctx, in, held, present)
	for name, cur := range present {
		if psk, ok := want[name]; ok && cur.hasKey(psk) {
			if _, routed := tag(name); routed {
				continue
			}
		}
		if holding[name] {
			continue
		}
		h.BeforeRemove(ctx, v, in, name)
		if err := ssm.Delete(ctx, name); err != nil {
			return err
		}
		h.AfterRemove(ctx, v, in, name)
		delete(present, name)
	}
	var unrouted []string
	for name, psk := range want {
		rt, routed := tag(name)
		if !routed {
			unrouted = append(unrouted, name)
			continue
		}
		cur, ok := present[name]
		switch {
		case !ok:
			h.BeforeAdd(in, name)
			if err := ssm.Add(ctx, name, psk, rt); err != nil {
				return err
			}
		case cur.RouteTag != "" && rt == "":
			if err := ssm.Untag(ctx, name, psk); err != nil {
				return err
			}
		case cur.RouteTag != rt:
			if err := ssm.Update(ctx, name, psk, rt); err != nil {
				return err
			}
		}
	}
	if len(unrouted) > 0 {
		slices.Sort(unrouted)
		d.logger().Warn("left out users whose route is not on the shared listener", "inbound", in.InboundTag, "users", unrouted)
	}
	return nil
}

// engineNames gives each user of sets its name in the engine. A user whose
// key the engine has, under any name of the same device and route, keeps that
// name. Otherwise it gets its own name, or, while a user that stays has that
// name with another key, one made from the device and the new key.
func engineNames(present map[string]SSMUser, sets ...map[string]string) map[string]string {
	users := map[string]string{}
	for _, set := range sets {
		maps.Copy(users, set)
	}
	order := slices.Sorted(maps.Keys(users))
	names, taken := map[string]string{}, map[string]bool{}
	assign := func(user, name string) { names[user], taken[name] = name, true }
	for _, user := range order {
		if cur, ok := present[user]; ok && cur.hasKey(users[user]) {
			assign(user, user)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(present)) {
		for _, user := range order {
			if names[user] == "" && !taken[name] && deviceRoute(name) == deviceRoute(user) && present[name].UPSK == users[user] {
				assign(user, name)
			}
		}
	}
	for _, user := range order {
		switch {
		case names[user] != "":
		case !taken[user]:
			assign(user, user)
		default:
			device, route, listener := strings.Cut(deviceRoute(user), "@")
			sum := sha256.Sum256([]byte("key\x00" + users[user]))
			name := device + "~" + hex.EncodeToString(sum[:6])
			if listener {
				name = ListenerUserName(name, route)
			}
			assign(user, name)
		}
	}
	return names
}

// deviceRoute is an engine user's device and route, without the "~" and
// digest that tell the device's keys apart.
func deviceRoute(user string) string {
	name, route, listener := strings.Cut(user, "@")
	device, _, _ := strings.Cut(name, "~")
	if listener {
		return ListenerUserName(device, route)
	}
	return device
}

func renamed(users, names map[string]string) map[string]string {
	out := make(map[string]string, len(users))
	for user, key := range users {
		out[names[user]] = key
	}
	return out
}

// hold gives the held users that are present the hold tag, and returns those
// that have it. A held user that is not present is not added. An engine
// without route tags (before Chantey 1.14.10-chantey.2) ignores the tag; its
// held users are not in the result, so they are deleted, which leaves their
// connections open there. The caller holds ssmMu.
func (d *Driver) hold(ctx context.Context, in ManagedInbound, held map[string]string, present map[string]SSMUser) map[string]bool {
	holding := map[string]bool{}
	ssm, tagged := in.ssm(), false
	for name, psk := range held {
		cur, ok := present[name]
		switch {
		case !ok:
		case cur.RouteTag == holdTag:
			holding[name] = true
		default:
			if err := ssm.Update(ctx, name, psk, holdTag); err != nil {
				d.logger().Warn("could not hold a user; removing it", "user", name, "inbound", in.InboundTag, "err", err)
				continue
			}
			tagged = true
		}
	}
	if !tagged {
		return holding
	}
	have, err := ssm.Users(ctx)
	if err != nil {
		d.logger().Warn("could not check the held users; removing them", "inbound", in.InboundTag, "err", err)
		return holding
	}
	for _, u := range have {
		if _, ok := held[u.Username]; ok && u.RouteTag == holdTag {
			holding[u.Username] = true
		}
	}
	return holding
}

// LKGRevision returns the revision of last-known-good, or 0.
func (d *Driver) LKGRevision() uint64 {
	target, err := os.Readlink(d.lkgLink())
	if err != nil {
		return 0
	}
	rel, err := readRelease(target)
	if err != nil {
		return 0
	}
	return rel.Revision
}

// UserChange adds or removes one device on the running release's managed
// inbounds.
type UserChange struct {
	Name string // the credential ID
	// InboundTags are the inbounds other than shared listeners; empty means
	// all of them.
	InboundTags []string
	// Key gives the device's credential on an inbound by its tag; a
	// removal does not call it.
	Key func(tag string) string
	// Listeners are the device's routes on shared listeners, with their
	// credentials unless it is a removal.
	Listeners []ListenerUser
	Remove    bool
}

// ListenerUser is a device's credential for one route on a shared listener.
type ListenerUser struct {
	ListenerTag, RouteInstanceID, Credential string
}

// SetUser applies a UserChange to the running engine and remembers it for
// the next engine start. A removal with neither inbound tags nor listener
// users removes the device from shared listeners too.
func (d *Driver) SetUser(ctx context.Context, c UserChange) error {
	d.ssmMu.Lock()
	defer d.ssmMu.Unlock()
	v := d.view()
	if v.Release == nil {
		return &StepError{Code: "not_running", Detail: "no release is running"}
	}
	users, err := d.loadUsers()
	if err != nil {
		users = usersOf(v.Release)
	}
	tags := map[string]bool{}
	for _, t := range c.InboundTags {
		tags[t] = true
	}
	everywhere := c.Remove && len(c.InboundTags) == 0 && len(c.Listeners) == 0
	for _, in := range v.Release.ManagedInbounds {
		set := users[in.InboundTag]
		if set == nil {
			set = map[string]string{}
			users[in.InboundTag] = set
		}
		changed := false
		switch {
		case in.Listener() && everywhere:
			for user := range set {
				if name, _ := SplitUser(user); name == c.Name {
					delete(set, user)
					changed = true
				}
			}
		case in.Listener():
			for _, l := range c.Listeners {
				if l.ListenerTag != in.InboundTag {
					continue
				}
				user := ListenerUserName(c.Name, l.RouteInstanceID)
				if c.Remove {
					delete(set, user)
				} else {
					set[user] = l.Credential
				}
				changed = true
			}
		case len(tags) == 0 || tags[in.InboundTag]:
			if c.Remove {
				delete(set, c.Name)
			} else {
				set[c.Name] = c.Key(in.InboundTag)
			}
			changed = true
		}
		if !changed {
			continue
		}
		if err := d.syncInbound(ctx, v, in, set); err != nil {
			return err
		}
	}
	return d.saveUsers(users)
}

// SyncUsers replaces the users of the given managed inbounds on the running
// release and remembers them for the next engine start. When some inbounds
// fail, the others have their users, and the error names those that failed.
func (d *Driver) SyncUsers(ctx context.Context, want map[string]map[string]string) error {
	d.ssmMu.Lock()
	defer d.ssmMu.Unlock()
	v := d.view()
	if v.Release == nil {
		return &StepError{Code: "not_running", Detail: "no release is running"}
	}
	users, err := d.loadUsers()
	if err != nil {
		users = usersOf(v.Release)
	}
	var ins []ManagedInbound
	missing := maps.Clone(want)
	for _, in := range v.Release.ManagedInbounds {
		if _, ok := want[in.InboundTag]; ok {
			ins = append(ins, in)
			delete(missing, in.InboundTag)
		}
	}
	failed, err := d.syncInbounds(ctx, v, ins, want)
	for _, in := range ins {
		set := want[in.InboundTag]
		if slices.Contains(failed, in.InboundTag) {
			// The next engine start adds every user remembered, or fails. So
			// this inbound keeps those it had that may stay, and neither one
			// that has to go nor a key the engine may have refused.
			had := users[in.InboundTag]
			set = maps.Clone(set)
			maps.DeleteFunc(set, func(name, key string) bool { return had[name] != key })
		}
		users[in.InboundTag] = set
	}
	if serr := d.saveUsers(users); serr != nil {
		return errors.Join(err, serr)
	}
	if len(missing) > 0 {
		return errors.Join(err, &StepError{Code: "inbound_not_running", Detail: strings.Join(slices.Sorted(maps.Keys(missing)), ",")})
	}
	return err
}

// restart stops the engine, starts it with rel and re-adds the managed users
// before returning, because every start leaves managed inbounds empty. A
// planned stop takes final snapshots first.
func (d *Driver) restart(ctx context.Context, rel *Release, users map[string]map[string]string) error {
	d.ssmMu.Lock()
	defer d.ssmMu.Unlock()
	return d.restartLocked(ctx, rel, users)
}

// restartLocked is restart with ssmMu held.
func (d *Driver) restartLocked(ctx context.Context, rel *Release, users map[string]map[string]string) error {
	d.mu.Lock()
	d.gen++
	d.mu.Unlock()
	if prev := d.view(); prev.Release != nil {
		d.hooks().BeforeStop(ctx, prev)
	}
	d.stop()
	cfg := filepath.Join(d.currentLink(), "config.json")
	bin := d.binary(rel.EngineVersion)
	exited := make(chan struct{})
	if d.Unit != "" {
		if err := d.letEngineRead(bin); err != nil {
			return fmt.Errorf("engine user %s: %w", d.User, err)
		}
		if err := selinux.LabelProgram(bin); err != nil {
			d.Log.Warn("could not give the engine binary SELinux's type for programs; systemd may refuse to start it", "binary", bin, "err", err)
		}
		pid, err := d.startUnit(ctx, bin, cfg)
		if err != nil {
			return err
		}
		state.WriteJSON(d.pidFile(), pidRecord{PID: pid, Binary: bin}, 0o600)
		d.mu.Lock()
		d.cmd, d.adopted, d.exited, d.running, d.stopping, d.startedAt = nil, pid, exited, rel, false, 0
		d.ready = false
		d.mu.Unlock()
		go d.watch(pid, exited)
	} else {
		if err := d.letEngineRead(bin); err != nil {
			return fmt.Errorf("engine user %s: %w", d.User, err)
		}
		attr, err := childAttr(d.User)
		if err != nil {
			return fmt.Errorf("engine user %s: %w", d.User, err)
		}
		cmd := exec.Command(bin, "run", "-c", cfg, "-D", d.StateDir)
		logf, err := os.OpenFile(d.engineLog(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		cmd.Stdout, cmd.Stderr = logf, logf
		cmd.SysProcAttr = attr
		if err := startChild(cmd, d.User != ""); err != nil {
			logf.Close()
			return err
		}
		state.WriteJSON(d.pidFile(), pidRecord{PID: cmd.Process.Pid, Binary: bin}, 0o600)
		d.mu.Lock()
		d.cmd, d.adopted, d.exited, d.running, d.stopping, d.startedAt = cmd, 0, exited, rel, false, 0
		d.ready = false
		d.mu.Unlock()
		go d.wait(cmd, exited, logf)
	}

	fail := func(err error) error {
		d.stop()
		d.mu.Lock()
		d.running = nil
		d.mu.Unlock()
		return err
	}
	if err := d.waitReady(ctx, rel, exited); err != nil {
		return fail(err)
	}
	if api, ok := apiOf(cfg); ok {
		if at, err := api.StartedAt(ctx); err == nil {
			d.mu.Lock()
			d.startedAt = at
			d.mu.Unlock()
		}
	}
	v := d.view()
	for _, in := range rel.ManagedInbounds {
		if err := d.syncInbound(ctx, v, in, users[in.InboundTag]); err != nil {
			return fail(fmt.Errorf("re-add users on %s: %w", in.InboundTag, err))
		}
	}
	if !d.markReady(exited) {
		return fail(errors.New("engine exited during start; see engine.log"))
	}
	d.hooks().Started(v)
	return nil
}

// markReady records that the engine has finished starting, unless it has
// already exited. It checks and sets under the same lock the watchers take
// after an exit, so each exit is handled exactly once: by the code starting
// the engine if it came first, by the watcher if it came after.
func (d *Driver) markReady(exited chan struct{}) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-exited:
		return false
	default:
	}
	d.ready = true
	return true
}

func (d *Driver) waitReady(ctx context.Context, rel *Release, exited chan struct{}) error {
	cfg, err := os.ReadFile(filepath.Join(d.currentLink(), "config.json"))
	if err != nil {
		return err
	}
	ports, udp := listenPorts(cfg), udpPorts(cfg)
	deadline := time.Now().Add(15 * time.Second)
	for {
		select {
		case <-exited:
			return errors.New("engine exited during start; see engine.log")
		default:
		}
		ready := true
		for _, addr := range ports {
			c, err := net.DialTimeout("tcp", dialable(addr), 200*time.Millisecond)
			if err != nil {
				ready = false
				break
			}
			c.Close()
		}
		for _, addr := range udp {
			if ready && !udpBound(addr) {
				ready = false
			}
		}
		if ready {
			for _, in := range rel.ManagedInbounds {
				if !in.ssm().Ready(ctx) {
					ready = false
					break
				}
			}
		}
		if ready {
			// An engine that fails right after binding is still a failed start.
			select {
			case <-exited:
				return errors.New("engine exited during start; see engine.log")
			case <-time.After(300 * time.Millisecond):
			}
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("engine did not become ready within 15s")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// wait reaps the engine. An exit that the Agent did not ask for, after the
// engine finished starting, restarts the same release and re-adds its users.
// An exit during the start is left to the code starting it, which reports
// the failure and, on a deploy, restores last-known-good.
func (d *Driver) wait(cmd *exec.Cmd, exited chan struct{}, logf *os.File) {
	err := cmd.Wait()
	logf.Close()
	close(exited)
	d.mu.Lock()
	unexpected := d.cmd == cmd && !d.stopping && d.ready
	rel, gen := d.running, d.gen
	d.mu.Unlock()
	if !unexpected || rel == nil {
		return
	}
	d.restartAfterExit(rel, gen, err)
}

// restartDelay is how long an engine that exited on its own stays down
// before it is started again. While starts fail the delay doubles, up to
// restartDelayMax.
var restartDelay, restartDelayMax = time.Second, time.Minute

// restartAfterExit restarts an engine that exited on its own, trying again
// while it fails to start. Its counters since the last poll are lost: at
// most one interval, never counted twice. It gives up as soon as a deploy, a
// rollback, Stop or Shutdown has changed the engine since generation gen.
func (d *Driver) restartAfterExit(rel *Release, gen uint64, cause error) {
	d.Log.Warn("engine exited unexpectedly, restarting", "err", cause)
	d.mu.Lock()
	if d.gen == gen {
		d.running = nil // nothing to snapshot: the counters went with the process
	}
	d.mu.Unlock()
	for delay := restartDelay; ; delay = min(2*delay, restartDelayMax) {
		time.Sleep(delay)
		users, uerr := d.loadUsers()
		if uerr != nil {
			users = usersOf(rel)
		}
		d.ssmMu.Lock()
		d.mu.Lock()
		overtaken := d.gen != gen
		d.mu.Unlock()
		if overtaken {
			d.ssmMu.Unlock()
			return
		}
		err := d.restartLocked(context.Background(), rel, users)
		d.mu.Lock()
		gen = d.gen
		d.mu.Unlock()
		d.ssmMu.Unlock()
		if err == nil {
			return
		}
		d.Log.Error("engine restart failed; trying again", "err", err, "in", min(2*delay, restartDelayMax))
	}
}

func (d *Driver) stop() {
	d.mu.Lock()
	cmd, exited, pid := d.cmd, d.exited, d.adopted
	d.stopping = true
	d.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	if pid == 0 {
		return
	}
	select {
	case <-exited:
		return
	default:
	}
	if d.Unit != "" && d.unitPID() == pid {
		// systemd sends SIGTERM, and SIGKILL after the unit's stop timeout.
		if out, err := exec.Command("systemctl", "stop", d.Unit).CombinedOutput(); err != nil {
			d.Log.Warn("could not stop the engine unit", "unit", d.Unit, "err", sanitize(string(out)))
			syscall.Kill(pid, syscall.SIGKILL)
		}
		<-exited
		os.Remove(d.pidFile())
		return
	}
	syscall.Kill(-pid, syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		syscall.Kill(-pid, syscall.SIGKILL)
		<-exited
	}
	os.Remove(d.pidFile())
}

// startUnit runs the engine as d.Unit and returns its main PID. Restarting
// is the Agent's job, as for a child process, so the unit does not restart
// on its own and is removed once it stops.
func (d *Driver) startUnit(ctx context.Context, bin, cfg string) (int, error) {
	if d.unitPID() > 0 {
		// An engine this process did not adopt still runs under the name.
		exec.CommandContext(ctx, "systemctl", "stop", d.Unit).Run()
	}
	// A unit left failed by an earlier engine would keep the name taken.
	exec.CommandContext(ctx, "systemctl", "reset-failed", d.Unit).Run()
	for {
		out, err := exec.CommandContext(ctx, "systemd-run", d.unitArgs(bin, cfg)...).CombinedOutput()
		if err == nil {
			break
		}
		// systemd rejects a transient unit with a setting it does not know,
		// which older versions do for some sandbox settings: start without
		// those.
		if name := unknownSetting(string(out)); name != "" && skipSetting(name) {
			d.Log.Warn("this systemd does not know a sandbox setting; the engine runs without it", "setting", name)
			continue
		}
		return 0, fmt.Errorf("systemd-run %s: %s", d.Unit, sanitize(string(out)))
	}
	if pid := d.unitPID(); pid > 0 {
		return pid, nil
	}
	return 0, fmt.Errorf("engine exited during start; see engine.log and journalctl -u %s", d.Unit)
}

// unitArgs are the systemd-run arguments for the engine unit, without the
// settings this systemd does not know.
func (d *Driver) unitArgs(bin, cfg string) []string {
	args := []string{"--unit=" + d.Unit, "--collect", "--quiet",
		"--description=Catboat engine (" + d.StateDir + ")",
		"-p", "TimeoutStopSec=5s",
		"-p", "LimitNOFILE=1048576"}
	if d.User != "" {
		args = append(args, "-p", "User="+d.User)
	}
	settings := append([]string{"StandardOutput=append:" + d.engineLog(), "StandardError=append:" + d.engineLog()}, sandbox...)
	skipped.Lock()
	for _, p := range settings {
		if name, _, _ := strings.Cut(p, "="); !skipped.names[name] {
			args = append(args, "-p", p)
		}
	}
	skipped.Unlock()
	return append(args, "--", bin, "run", "-c", cfg, "-D", d.StateDir)
}

// skipped holds the settings the running systemd rejected; without the
// output settings, the engine's output goes to the journal.
var skipped struct {
	sync.Mutex
	names map[string]bool
}

// skipSetting leaves out a sandbox or output setting from now on, and
// reports whether it is one that may be left out.
func skipSetting(name string) bool {
	ok := strings.HasPrefix(name, "Standard")
	for _, p := range sandbox {
		ok = ok || strings.HasPrefix(p, name+"=")
	}
	skipped.Lock()
	defer skipped.Unlock()
	if !ok || skipped.names[name] {
		return false
	}
	if skipped.names == nil {
		skipped.names = map[string]bool{}
	}
	skipped.names[name] = true
	return true
}

// unknownSetting returns the setting systemd-run names as unknown, from
// "Unknown assignment: LockPersonality=yes" (the client) or "Cannot set
// property LockPersonality, or unknown property." (the manager).
func unknownSetting(out string) string {
	if _, rest, ok := strings.Cut(out, "Unknown assignment: "); ok {
		name, _, _ := strings.Cut(rest, "=")
		return strings.TrimSpace(name)
	}
	if _, rest, ok := strings.Cut(out, "Cannot set property "); ok {
		name, _, _ := strings.Cut(rest, ",")
		return strings.TrimSpace(name)
	}
	return ""
}

// sandbox is what the engine unit may do: bind its ports, read its
// configuration and use the network, and little else.
var sandbox = []string{
	"NoNewPrivileges=yes",
	"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
	"AmbientCapabilities=CAP_NET_BIND_SERVICE",
	"ProtectSystem=strict",
	"ProtectHome=read-only",
	"PrivateDevices=yes",
	"ProtectKernelTunables=yes",
	"ProtectKernelModules=yes",
	"ProtectKernelLogs=yes",
	"ProtectControlGroups=yes",
	"ProtectClock=yes",
	"ProtectHostname=yes",
	"RestrictNamespaces=yes",
	"RestrictRealtime=yes",
	"RestrictSUIDSGID=yes",
	"LockPersonality=yes",
	"MemoryDenyWriteExecute=yes",
	"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
	"SystemCallArchitectures=native",
	"SystemCallFilter=@system-service",
}

// MinSystemd is the oldest systemd that can run the engine as a unit: the
// unit is removed after it stops (--collect) only from 236 on.
const MinSystemd = 236

var systemdVersion struct {
	once sync.Once
	v    int
}

// SystemdVersion returns the version of the running systemd, or 0 when it
// cannot be read.
func SystemdVersion() int {
	systemdVersion.once.Do(func() {
		out, err := exec.Command("systemctl", "--version").Output()
		if err != nil {
			return
		}
		systemdVersion.v = parseSystemdVersion(string(out))
	})
	return systemdVersion.v
}

// parseSystemdVersion reads the first line of systemctl --version, such as
// "systemd 239 (239-82.el8_10.19)".
func parseSystemdVersion(s string) int {
	f := strings.Fields(s)
	if len(f) < 2 || f[0] != "systemd" {
		return 0
	}
	v, _ := strconv.Atoi(f[1])
	return v
}

// letEngineRead gives d.User's group a way through the state directory to
// the running configuration and to bin: search only on the directories,
// read on config.json, and the certificates' directories and files
// (shareCertificateDirs). Everything else in the state directory stays the
// Agent's alone.
func (d *Driver) letEngineRead(bin string) error {
	if d.User == "" {
		return nil
	}
	gid, err := lookupGID(d.User)
	if err != nil {
		return err
	}
	rel, err := filepath.EvalSymlinks(d.currentLink())
	if err != nil {
		return err
	}
	for _, p := range []struct {
		path string
		mode os.FileMode
	}{
		{d.StateDir, 0o710},
		{d.releasesDir(), 0o710},
		{rel, 0o710},
		{filepath.Join(rel, "config.json"), 0o640},
		{filepath.Join(d.StateDir, "engines"), 0o710},
		{filepath.Join(d.StateDir, "engines", EngineName), 0o710},
		{filepath.Dir(bin), 0o710},
		{bin, 0o750},
	} {
		if err := os.Chown(p.path, -1, gid); err != nil {
			return err
		}
		if err := os.Chmod(p.path, p.mode); err != nil {
			return err
		}
	}
	return d.shareCertificateDirs(gid)
}

func lookupGID(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Gid)
}

// unitPID returns the main PID of d.Unit, or 0 when it is not running.
func (d *Driver) unitPID() int {
	out, err := exec.Command("systemctl", "show", "-p", "MainPID", "--value", d.Unit).Output()
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return pid
}

// Shutdown takes final snapshots when the Agent exits and leaves the engine
// running: restarting or upgrading the Agent does not disconnect anyone, and
// the next Agent process adopts the engine (Resume).
func (d *Driver) Shutdown() {
	d.ssmMu.Lock()
	defer d.ssmMu.Unlock()
	if v := d.view(); v.Release != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		d.hooks().BeforeStop(ctx, v)
		cancel()
	}
	d.mu.Lock()
	d.stopping = true // the engine's exit from now on is not this process's to handle
	d.gen++
	d.mu.Unlock()
}

// Stop stops the engine after final snapshots, for when the Host stops
// serving.
func (d *Driver) Stop() {
	d.ssmMu.Lock()
	defer d.ssmMu.Unlock()
	if v := d.view(); v.Release != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		d.hooks().BeforeStop(ctx, v)
		cancel()
	}
	d.stop()
	d.mu.Lock()
	d.running = nil
	d.gen++
	d.mu.Unlock()
}

func (d *Driver) saveUsers(u map[string]map[string]string) error {
	return state.WriteJSON(d.usersFile(), u, 0o600)
}

func (d *Driver) loadUsers() (map[string]map[string]string, error) {
	u := map[string]map[string]string{}
	err := state.ReadJSON(d.usersFile(), &u)
	return u, err
}

// prune keeps the five newest releases plus current and last-known-good.
func (d *Driver) prune(keep string) {
	entries, err := os.ReadDir(d.releasesDir())
	if err != nil {
		return
	}
	cur, _ := os.Readlink(d.currentLink())
	type rel struct {
		name string
		rev  uint64
	}
	var all []rel
	for _, e := range entries {
		if !e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		rev, _ := strconv.ParseUint(strings.SplitN(e.Name(), "-", 2)[0], 10, 64)
		all = append(all, rel{e.Name(), rev})
	}
	if len(all) <= 5 {
		return
	}
	var newest uint64
	for _, r := range all {
		if r.rev > newest {
			newest = r.rev
		}
	}
	for _, r := range all {
		p := filepath.Join(d.releasesDir(), r.name)
		if p == keep || p == cur || r.rev+5 > newest {
			continue
		}
		os.RemoveAll(p)
	}
}

func readRelease(dir string) (*Release, error) {
	var r Release
	if err := state.ReadJSON(filepath.Join(dir, "meta.json"), &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func usersOf(rel *Release) map[string]map[string]string {
	u := map[string]map[string]string{}
	for _, in := range rel.ManagedInbounds {
		m := map[string]string{}
		for k, v := range in.Users {
			m[k] = v
		}
		u[in.InboundTag] = m
	}
	return u
}

// swapLink points link at target atomically (symlink + rename).
func swapLink(link, target string) error {
	tmp := link + ".new"
	os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, link)
}

type sbConfig struct {
	Inbounds []struct {
		Type       string `json:"type"`
		Listen     string `json:"listen"`
		ListenPort int    `json:"listen_port"`
		Network    string `json:"network"`
		TLS        *struct {
			CertificatePath string `json:"certificate_path"`
			KeyPath         string `json:"key_path"`
		} `json:"tls"`
	} `json:"inbounds"`
	Services []struct {
		Type       string `json:"type"`
		Listen     string `json:"listen"`
		ListenPort int    `json:"listen_port"`
		Secret     string `json:"secret"`
	} `json:"services"`
}

// udpOnly are the inbound types that listen on UDP only, for QUIC.
var udpOnly = []string{"hysteria", "hysteria2", "tuic"}

// bothByDefault are the inbound types whose "network" chooses TCP, UDP or,
// when empty, both.
var bothByDefault = []string{"shadowsocks", "direct"}

// transports says whether an inbound listens on TCP and on UDP.
func transports(typ, network string) (tcp, udp bool) {
	switch {
	case slices.Contains(udpOnly, typ):
		return false, true
	case network == "tcp":
		return true, false
	case network == "udp":
		return false, true
	case slices.Contains(bothByDefault, typ):
		return true, true
	}
	return true, false
}

// listenAddr is an address a configuration listens on, by transport, and
// who holds it when it is busy.
type listenAddr struct {
	Proto   string // "tcp" or "udp"
	Addr    string // host:port
	holders []portowner.Owner
}

func (a listenAddr) String() string { return a.Addr + "/" + a.Proto }

// configAddrs are the addresses a configuration listens on, on each
// transport.
func configAddrs(config []byte) []listenAddr {
	var c sbConfig
	if json.Unmarshal(config, &c) != nil {
		return nil
	}
	var out []listenAddr
	for _, in := range c.Inbounds {
		if in.ListenPort <= 0 {
			continue
		}
		addr := net.JoinHostPort(orAny(in.Listen), strconv.Itoa(in.ListenPort))
		tcp, udp := transports(in.Type, in.Network)
		if tcp {
			out = append(out, listenAddr{Proto: "tcp", Addr: addr})
		}
		if udp {
			out = append(out, listenAddr{Proto: "udp", Addr: addr})
		}
	}
	for _, s := range c.Services {
		if s.ListenPort > 0 {
			out = append(out, listenAddr{Proto: "tcp", Addr: net.JoinHostPort(orAny(s.Listen), strconv.Itoa(s.ListenPort))})
		}
	}
	return out
}

// listenPorts are the TCP addresses a configuration listens on.
func listenPorts(config []byte) []string {
	var out []string
	for _, a := range configAddrs(config) {
		if a.Proto == "tcp" {
			out = append(out, a.Addr)
		}
	}
	return out
}

// portOf is the port of a host:port address.
func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return port
}

// udpPorts are the addresses of the inbounds that listen on UDP only.
func udpPorts(config []byte) []string {
	var c sbConfig
	if json.Unmarshal(config, &c) != nil {
		return nil
	}
	var out []string
	for _, in := range c.Inbounds {
		if tcp, udp := transports(in.Type, in.Network); in.ListenPort > 0 && udp && !tcp {
			out = append(out, net.JoinHostPort(orAny(in.Listen), strconv.Itoa(in.ListenPort)))
		}
	}
	return out
}

// udpBound reports whether a UDP socket is bound to addr's port, as the
// kernel lists them. It does not bind the port itself, which could make the
// engine fail to. Without /proc it cannot tell and says yes.
func udpBound(addr string) bool {
	_, port, _ := net.SplitHostPort(addr)
	p, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	want := fmt.Sprintf(":%04X", p)
	seen := false
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		seen = true
		for _, line := range strings.Split(string(b), "\n")[1:] {
			// sl local_address rem_address st ...: local_address is IP:PORT in hex.
			if fields := strings.Fields(line); len(fields) > 1 && strings.HasSuffix(fields[1], want) {
				return true
			}
		}
	}
	return !seen
}

func apiOf(path string) (API, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return API{}, false
	}
	var c sbConfig
	if json.Unmarshal(b, &c) != nil {
		return API{}, false
	}
	for _, s := range c.Services {
		if s.Type == "api" {
			return API{Port: uint32(s.ListenPort), Secret: s.Secret}, true
		}
	}
	return API{}, false
}

func orAny(h string) string {
	if h == "" || h == "::" {
		return "0.0.0.0"
	}
	return h
}

func dialable(addr string) string {
	host, port, _ := net.SplitHostPort(addr)
	if host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// sanitize keeps engine output short and drops anything that looks like a key.
func sanitize(s string) string {
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if strings.Contains(strings.ToLower(l), "password") || strings.Contains(l, "uPSK") {
			continue
		}
		lines = append(lines, l)
		if len(lines) == 5 {
			break
		}
	}
	return strings.Join(lines, "\n")
}
