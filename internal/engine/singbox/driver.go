// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package singbox drives the official sing-box binary: install from the signed
// manifest, check, run, switch releases atomically and roll back to
// last-known-good (design 5.3, 5.4).
package singbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/packet-boats/catboat-agent/internal/state"
)

// ManagedInbound and PathCheck mirror the protocol messages so that a release
// can be restored after an Agent restart without the control plane.
type ManagedInbound struct {
	InboundTag string            `json:"inbound_tag"`
	SSMPath    string            `json:"ssm_path"`
	SSMPort    uint32            `json:"ssm_port"`
	Users      map[string]string `json:"users"` // credential ID -> uPSK
}

type PathCheck struct {
	RouteInstanceID     string `json:"route_instance_id"`
	SocksAddress        string `json:"socks_address"`
	SocksUsername       string `json:"socks_username"`
	SocksPassword       string `json:"socks_password"`
	EchoURL             string `json:"echo_url"`
	ExpectEgressAddress string `json:"expect_egress_address"`
}

// Release is one prepared revision. meta.json holds secrets and is 0600.
type Release struct {
	Revision        uint64           `json:"revision"`
	ConfigDigest    string           `json:"config_digest"`
	EngineVersion   string           `json:"engine_version"`
	ManagedInbounds []ManagedInbound `json:"managed_inbounds"`
	PathChecks      []PathCheck      `json:"path_checks"`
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

	mu        sync.Mutex
	cmd       *exec.Cmd
	exited    chan struct{}
	running   *Release
	startedAt int64
	stopping  bool
}

func (d *Driver) releasesDir() string { return filepath.Join(d.StateDir, "releases") }
func (d *Driver) currentLink() string { return filepath.Join(d.StateDir, "current") }
func (d *Driver) lkgLink() string     { return filepath.Join(d.StateDir, "lkg") }
func (d *Driver) usersFile() string   { return filepath.Join(d.StateDir, "users.json") }

func releaseName(rev uint64, digest string) string {
	if len(digest) > 12 {
		digest = digest[:12]
	}
	return fmt.Sprintf("%d-%s", rev, digest)
}

// Prepare writes a read-only release directory and runs "sing-box check" with
// the target engine version. Nothing that is running changes.
func (d *Driver) Prepare(ctx context.Context, rel Release, config []byte) error {
	sum := sha256.Sum256(config)
	if got := hex.EncodeToString(sum[:]); got != rel.ConfigDigest {
		return &StepError{Code: "config_digest_mismatch", Detail: "config does not match its digest"}
	}
	if _, ok := d.installedSum(rel.EngineVersion); !ok {
		return &StepError{Code: "engine_not_installed", Detail: "sing-box " + rel.EngineVersion + " is not installed"}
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
	if err := d.checkPorts(config); err != nil {
		os.RemoveAll(tmp)
		return err
	}
	os.RemoveAll(dir)
	return os.Rename(tmp, dir)
}

func (d *Driver) check(ctx context.Context, version, path string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, d.binary(version), "check", "-c", path).CombinedOutput()
	if err != nil {
		return &StepError{Code: "engine_check_failed", Detail: sanitize(string(out))}
	}
	return nil
}

// checkPorts makes sure every port the new config listens on is either free
// or held by the running engine (which will release it on switch).
func (d *Driver) checkPorts(config []byte) error {
	want := listenPorts(config)
	d.mu.Lock()
	var held map[string]bool
	if d.running != nil {
		if b, err := os.ReadFile(filepath.Join(d.currentLink(), "config.json")); err == nil {
			held = map[string]bool{}
			for _, p := range listenPorts(b) {
				held[p] = true
			}
		}
	}
	d.mu.Unlock()
	for _, addr := range want {
		if held[addr] {
			continue
		}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return &StepError{Code: "port_in_use", Detail: addr}
		}
		l.Close()
	}
	return nil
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
	if err := swapLink(d.currentLink(), dir); err != nil {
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
	dir := filepath.Join(d.releasesDir(), releaseName(running.Revision, running.ConfigDigest))
	if err := swapLink(d.lkgLink(), dir); err != nil {
		return err
	}
	d.prune(dir)
	return nil
}

// Rollback restores last-known-good.
func (d *Driver) Rollback(ctx context.Context) error {
	return d.restoreLKG(ctx)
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

// Resume starts whatever "current" points to after an Agent restart.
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
	return d.restart(ctx, rel, users)
}

// Running returns the running release, if any.
func (d *Driver) Running() (*Release, int, int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	pid := 0
	if d.cmd != nil && d.cmd.Process != nil {
		pid = d.cmd.Process.Pid
	}
	return d.running, pid, d.startedAt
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

// SetUser adds or removes one user on the running release's managed inbounds
// and remembers it for the next engine start.
func (d *Driver) SetUser(ctx context.Context, inboundTags []string, name, psk string, remove bool) error {
	d.mu.Lock()
	rel := d.running
	d.mu.Unlock()
	if rel == nil {
		return &StepError{Code: "not_running", Detail: "no release is running"}
	}
	users, err := d.loadUsers()
	if err != nil {
		users = usersOf(rel)
	}
	tags := map[string]bool{}
	for _, t := range inboundTags {
		tags[t] = true
	}
	for _, in := range rel.ManagedInbounds {
		if len(tags) > 0 && !tags[in.InboundTag] {
			continue
		}
		if users[in.InboundTag] == nil {
			users[in.InboundTag] = map[string]string{}
		}
		ssm := SSM{Port: in.SSMPort, Path: in.SSMPath}
		if remove {
			delete(users[in.InboundTag], name)
			if err := ssm.Delete(ctx, name); err != nil {
				return err
			}
		} else {
			users[in.InboundTag][name] = psk
			if err := ssm.Sync(ctx, users[in.InboundTag]); err != nil {
				return err
			}
		}
	}
	return d.saveUsers(users)
}

// SyncUsers replaces the users of the given managed inbounds on the running
// release and remembers them for the next engine start.
func (d *Driver) SyncUsers(ctx context.Context, want map[string]map[string]string) error {
	d.mu.Lock()
	rel := d.running
	d.mu.Unlock()
	if rel == nil {
		return &StepError{Code: "not_running", Detail: "no release is running"}
	}
	users, err := d.loadUsers()
	if err != nil {
		users = usersOf(rel)
	}
	var missing []string
	for tag, set := range want {
		found := false
		for _, in := range rel.ManagedInbounds {
			if in.InboundTag != tag {
				continue
			}
			found = true
			if err := (SSM{Port: in.SSMPort, Path: in.SSMPath}).Sync(ctx, set); err != nil {
				return err
			}
			users[tag] = set
		}
		if !found {
			missing = append(missing, tag)
		}
	}
	if err := d.saveUsers(users); err != nil {
		return err
	}
	if len(missing) > 0 {
		return &StepError{Code: "inbound_not_running", Detail: strings.Join(missing, ",")}
	}
	return nil
}

// restart stops the engine, starts it with rel and re-adds the managed users
// before returning, because every start leaves managed inbounds empty
// (design 7.3 rule 3, 5.4).
func (d *Driver) restart(ctx context.Context, rel *Release, users map[string]map[string]string) error {
	d.stop()
	cfg := filepath.Join(d.currentLink(), "config.json")
	cmd := exec.Command(d.binary(rel.EngineVersion), "run", "-c", cfg, "-D", d.StateDir)
	logf, err := os.OpenFile(filepath.Join(d.StateDir, "engine.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		logf.Close()
		return err
	}
	exited := make(chan struct{})
	d.mu.Lock()
	d.cmd, d.exited, d.running, d.stopping, d.startedAt = cmd, exited, rel, false, 0
	d.mu.Unlock()
	go d.wait(cmd, exited, logf)

	if err := d.waitReady(ctx, rel, cmd, exited); err != nil {
		d.stop()
		d.mu.Lock()
		d.running = nil
		d.mu.Unlock()
		return err
	}
	for _, in := range rel.ManagedInbounds {
		ssm := SSM{Port: in.SSMPort, Path: in.SSMPath}
		if err := ssm.Sync(ctx, users[in.InboundTag]); err != nil {
			d.stop()
			d.mu.Lock()
			d.running = nil
			d.mu.Unlock()
			return fmt.Errorf("re-add users on %s: %w", in.InboundTag, err)
		}
	}
	if api, ok := apiOf(cfg); ok {
		if at, err := api.StartedAt(ctx); err == nil {
			d.mu.Lock()
			d.startedAt = at
			d.mu.Unlock()
		}
	}
	return nil
}

func (d *Driver) waitReady(ctx context.Context, rel *Release, cmd *exec.Cmd, exited chan struct{}) error {
	cfg, err := os.ReadFile(filepath.Join(d.currentLink(), "config.json"))
	if err != nil {
		return err
	}
	ports := listenPorts(cfg)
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
		if ready {
			for _, in := range rel.ManagedInbounds {
				if !(SSM{Port: in.SSMPort, Path: in.SSMPath}).Ready(ctx) {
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

// wait reaps the engine. An exit that the Agent did not ask for restarts the
// same release and re-adds its users.
func (d *Driver) wait(cmd *exec.Cmd, exited chan struct{}, logf *os.File) {
	err := cmd.Wait()
	logf.Close()
	close(exited)
	d.mu.Lock()
	unexpected := d.cmd == cmd && !d.stopping
	rel := d.running
	d.mu.Unlock()
	if !unexpected || rel == nil {
		return
	}
	d.Log.Warn("engine exited unexpectedly, restarting", "err", err)
	time.Sleep(time.Second)
	users, uerr := d.loadUsers()
	if uerr != nil {
		users = usersOf(rel)
	}
	if err := d.restart(context.Background(), rel, users); err != nil {
		d.Log.Error("engine restart failed", "err", err)
	}
}

func (d *Driver) stop() {
	d.mu.Lock()
	cmd, exited := d.cmd, d.exited
	d.stopping = true
	d.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	select {
	case <-exited:
		return
	default:
	}
	syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-exited
	}
}

// Shutdown stops the engine when the Agent exits.
func (d *Driver) Shutdown() { d.stop() }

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
		Listen     string `json:"listen"`
		ListenPort int    `json:"listen_port"`
	} `json:"inbounds"`
	Services []struct {
		Type       string `json:"type"`
		Listen     string `json:"listen"`
		ListenPort int    `json:"listen_port"`
		Secret     string `json:"secret"`
	} `json:"services"`
}

func listenPorts(config []byte) []string {
	var c sbConfig
	if json.Unmarshal(config, &c) != nil {
		return nil
	}
	var out []string
	for _, in := range c.Inbounds {
		if in.ListenPort > 0 {
			out = append(out, net.JoinHostPort(orAny(in.Listen), strconv.Itoa(in.ListenPort)))
		}
	}
	for _, s := range c.Services {
		if s.ListenPort > 0 {
			out = append(out, net.JoinHostPort(orAny(s.Listen), strconv.Itoa(s.ListenPort)))
		}
	}
	return out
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
