// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package selfupdate replaces the running Agent with a signed release of
// itself, and switches back when the new release does not prove itself.
//
// The Agent's releases live in <state>/agent: one directory per version
// with its binary, a link current to the release that runs, and a link
// previous to the one kept for a rollback. The binary the service starts,
// /usr/local/bin/catboat-agent, stays the one installed: the Agent's unit
// keeps /usr read-only, and SELinux lets systemd start programs there but
// not under the state directory. Before its first upgrade it copies itself
// into agent/ as the previous release, and when it starts later it hands
// over to the current release, unless it is newer: then it was installed by
// hand again and wins (Launch). With SELinux on, each release gets the type
// of programs before it runs.
//
// An upgrade stages the release, switches the links and replaces the
// running process with the new binary (exec), so that the service manager
// sees one process throughout and the engine, which runs apart from the
// Agent, keeps every connection. The new release starts on probation,
// recorded in agent/upgrade.json: unless the control plane confirms it
// before the probation ends, or when it fails to start more than MaxStarts
// times, the links go back and the previous release runs again.
package selfupdate

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/packet-boats/catboat-agent/internal/selinux"
	"github.com/packet-boats/catboat-agent/internal/state"
	"github.com/packet-boats/catboat-agent/manifest"
)

// Component is the Agent's name in its signed manifest.
const Component = "catboat-agent"

// binaryName is the Agent's file name in a release directory.
const binaryName = "catboat-agent"

const (
	// DefaultProbation is how long a new release has to be confirmed.
	DefaultProbation = 5 * time.Minute
	// MaxStarts is how many times a release on probation may start; the
	// start after that switches back.
	MaxStarts = 3
	// MinFreeBytes is the free space the state directory's file system
	// needs before a release is fetched: the archive and the binary.
	MinFreeBytes = 128 << 20
	// ExecEnv is set when one Agent process hands over to another, so that
	// a release that does not answer to its own directory cannot loop.
	ExecEnv = "CATBOAT_AGENT_HANDOVER"
)

// Stages of upgrade.json.
const (
	StageProbation  = "probation"
	StageConfirmed  = "confirmed"
	StageRolledBack = "rolled_back"
)

// Kinds of upgrade.json.
const (
	KindUpgrade  = "upgrade"
	KindRollback = "rollback"
)

// Error carries a stable code for AgentUpgradeEvent.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

func fail(code, format string, a ...any) error { return &Error{code, fmt.Sprintf(format, a...)} }

// Record is the last upgrade or rollback, kept in agent/upgrade.json.
type Record struct {
	OperationID string    `json:"operation_id"`
	Kind        string    `json:"kind"`
	From        string    `json:"from"` // the release that ran before the switch
	To          string    `json:"to"`   // the release switched to
	Stage       string    `json:"stage"`
	SwitchedAt  time.Time `json:"switched_at"`
	Until       time.Time `json:"until,omitzero"` // end of probation
	Starts      int       `json:"starts"`         // starts of To while on probation
	ErrorCode   string    `json:"error_code,omitempty"`
	ErrorDetail string    `json:"error_detail,omitempty"`
	// Reported is set once the outcome reached the control plane.
	Reported bool `json:"reported"`
}

// Running is the release that runs after the record: To, unless an upgrade
// was switched back.
func (r *Record) Running() string {
	if r.Kind == KindUpgrade && r.Stage == StageRolledBack {
		return r.From
	}
	return r.To
}

// Left is the release the record moved away from.
func (r *Record) Left() string {
	if r.Kind == KindUpgrade && r.Stage == StageRolledBack {
		return r.To
	}
	return r.From
}

// Fetcher streams an artifact named in the manifest from the control plane.
type Fetcher func(ctx context.Context, name, sha256hex string, w io.Writer) error

// Releases are the Agent's releases in a state directory, seen from the
// release that runs.
type Releases struct {
	StateDir string
	Version  string // of the running Agent
	Log      *slog.Logger

	// Executable returns the running binary; os.Executable when nil.
	Executable func() (string, error)
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// FreeBytes returns the space left for the state directory; nil
	// skips the check.
	FreeBytes func(dir string) (uint64, bool)

	mu sync.Mutex
}

func (r *Releases) dir() string                { return filepath.Join(r.StateDir, "agent") }
func (r *Releases) link(name string) string    { return filepath.Join(r.dir(), name) }
func (r *Releases) releaseDir(v string) string { return filepath.Join(r.dir(), v) }
func (r *Releases) recordPath() string         { return filepath.Join(r.dir(), "upgrade.json") }

// Binary is the path of a release's binary in agent/.
func (r *Releases) Binary(version string) string {
	return filepath.Join(r.releaseDir(version), binaryName)
}

func (r *Releases) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Current is the version agent/current names, or "" before the first
// upgrade of an Agent installed by hand.
func (r *Releases) Current() string { return r.target("current") }

// Previous is the version kept for a rollback, or "".
func (r *Releases) Previous() string {
	v := r.target("previous")
	if v == "" || v == r.Version || !exists(r.Binary(v)) {
		return ""
	}
	return v
}

func (r *Releases) target(name string) string {
	t, err := os.Readlink(r.link(name))
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

// Record returns upgrade.json, or nil when there is none.
func (r *Releases) Record() *Record {
	var rec Record
	if err := state.ReadJSON(r.recordPath(), &rec); err != nil {
		return nil
	}
	return &rec
}

func (r *Releases) save(rec *Record) error { return state.WriteJSON(r.recordPath(), rec, 0o600) }

// Status is what the heartbeat reports: the release kept for a rollback,
// and the end of probation while the running release is on it.
func (r *Releases) Status() (previous, probation string, until time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	previous = r.Previous()
	if rec := r.Record(); rec != nil && rec.Stage == StageProbation && rec.To == r.Version {
		probation, until = rec.To, rec.Until
	}
	return previous, probation, until
}

// Launch runs first when the Agent starts as a service. It returns the
// binary this process must hand over to before it does anything else, or
// "" to go on:
//
//   - the current release, when this binary is an older one, such as the
//     plain file of an Agent installed by hand and upgraded since;
//   - the previous release, when the current one is on probation and has
//     started more than MaxStarts times or outlived its probation.
//
// A binary newer than the current release was installed by hand: it becomes
// the current release, and the one it replaces is kept for a rollback.
func (r *Releases) Launch() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.Current()
	if cur == "" {
		return "", nil // never upgraded
	}
	if cur != r.Version {
		switch {
		case VersionLess(cur, r.Version):
			return "", r.adopt(cur)
		case os.Getenv(ExecEnv) == "" && exists(r.Binary(cur)):
			return r.Binary(cur), nil
		}
		r.Log.Warn("the current Agent release is not the one that runs; going on with this one", "current", cur, "running", r.Version)
		return "", nil
	}
	rec := r.Record()
	if rec == nil || rec.Stage != StageProbation {
		return "", nil
	}
	if rec.To != r.Version {
		if rec.From == r.Version {
			// The switch stopped before the link changed.
			rec.Stage, rec.ErrorCode, rec.ErrorDetail, rec.Reported = StageRolledBack, "probation_failed",
				fmt.Sprintf("the switch to Agent %s did not complete", rec.To), false
			return "", r.save(rec)
		}
		return "", nil
	}
	rec.Starts++
	reason := ""
	switch {
	case rec.Starts > MaxStarts:
		reason = fmt.Sprintf("Agent %s stopped %d times on probation", rec.To, rec.Starts-1)
	case r.now().After(rec.Until):
		reason = fmt.Sprintf("Agent %s was not confirmed by %s", rec.To, rec.Until.UTC().Format(time.RFC3339))
	}
	if reason == "" {
		return "", r.save(rec)
	}
	return r.rollBack(rec, "probation_failed", reason)
}

// adopt makes the running binary, installed by hand and newer than the
// current release, the current release, and keeps the one it replaces for
// a rollback. An upgrade still on probation is over.
func (r *Releases) adopt(cur string) error {
	if err := r.keepRunning(); err != nil {
		return fmt.Errorf("keep the Agent installed by hand in %s: %w", r.dir(), err)
	}
	if exists(r.Binary(cur)) {
		if err := swapLink(r.link("previous"), cur); err != nil {
			return err
		}
	}
	if err := swapLink(r.link("current"), r.Version); err != nil {
		return err
	}
	os.Remove(r.recordPath())
	r.Log.Info("this Agent was installed by hand; it is the current release now", "version", r.Version, "previous", cur)
	return nil
}

// RollBack switches a release on probation back to the one before it, for
// a reason the Agent found (code probation_failed), and returns the binary
// to hand over to.
func (r *Releases) RollBack(code, detail string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.Record()
	if rec == nil || rec.Stage != StageProbation || rec.To != r.Version {
		return "", fail("not_on_probation", "Agent %s is not on probation", r.Version)
	}
	return r.rollBack(rec, code, detail)
}

func (r *Releases) rollBack(rec *Record, code, detail string) (string, error) {
	back := rec.From
	if !exists(r.Binary(back)) {
		r.Log.Error("cannot switch back: the previous Agent release is gone; keeping this one", "previous", back, "reason", detail)
		rec.Stage, rec.ErrorCode, rec.ErrorDetail = StageConfirmed, code, detail+"; the previous release is gone, so this one stays"
		r.save(rec)
		return "", fail(code, "%s", rec.ErrorDetail)
	}
	rec.Stage, rec.ErrorCode, rec.ErrorDetail, rec.Reported = StageRolledBack, code, detail, false
	if err := r.save(rec); err != nil {
		return "", err
	}
	if err := swapLink(r.link("current"), back); err != nil {
		return "", err
	}
	os.Remove(r.link("previous"))
	r.Log.Warn("switching back to the previous Agent release", "from", rec.To, "to", back, "reason", detail)
	return r.Binary(back), nil
}

// Stage fetches, checks and stages a release for an upgrade and returns its
// binary. It refuses while another upgrade is on probation, a version that
// is not newer than the running one or is newer than the control plane, a
// manifest that is not signed by a trusted key or is not the Agent's, and a
// revoked build. A release staged before is checked again, not fetched.
func (r *Releases) Stage(ctx context.Context, version, controlPlane string, raw, sig []byte, trusted []ed25519.PublicKey, fetch Fetcher) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec := r.Record(); rec != nil && rec.Stage == StageProbation && rec.To == r.Version {
		return "", fail("upgrade_in_progress", "Agent %s is still on probation", r.Version)
	}
	if !VersionLess(r.Version, version) {
		return "", fail("agent_version_not_allowed", "Agent %s is not newer than the running %s; an older release only comes back by a rollback", version, r.Version)
	}
	if controlPlane != "" && VersionLess(controlPlane, version) {
		return "", fail("agent_version_not_allowed", "Agent %s is newer than the control plane, %s", version, controlPlane)
	}
	m, err := manifest.Verify(raw, sig, trusted)
	if err != nil {
		code := "manifest_invalid"
		switch {
		case errors.Is(err, manifest.ErrNoTrustedKeys):
			code = "no_trusted_manifest_keys"
		case errors.Is(err, manifest.ErrSignature):
			code = "manifest_signature_invalid"
		}
		return "", fail(code, "%v", err)
	}
	if m.Engine != Component {
		return "", fail("manifest_invalid", "the manifest is for %q, not %s", m.Engine, Component)
	}
	revoked, err := state.RememberRevoked(r.StateDir, m.Revoked)
	if err != nil {
		return "", fail("revoked_list_unwritable", "%v", err)
	}
	art, err := m.Find(Component, version, runtime.GOOS, runtime.GOARCH)
	if rv, ok := manifest.IsRevoked(revoked, Component, version, art.SHA256); ok {
		detail := Component + " " + version
		if rv.Reason != "" {
			detail += ": " + rv.Reason
		}
		return "", fail("build_revoked", "%s", detail)
	}
	if err != nil {
		code := "version_not_in_manifest"
		if errors.Is(err, manifest.ErrPlatform) {
			code = "platform_not_in_manifest"
		}
		return "", fail(code, "%s %s %s/%s", Component, version, runtime.GOOS, runtime.GOARCH)
	}
	if err := os.MkdirAll(r.dir(), 0o700); err != nil {
		return "", fail("stage_failed", "%v", err)
	}
	if r.staged(version, art.SHA256) {
		return r.Binary(version), r.check(ctx, r.Binary(version), version)
	}
	if r.FreeBytes != nil {
		if free, ok := r.FreeBytes(r.dir()); ok && free < MinFreeBytes {
			return "", fail("insufficient_disk", "%d MiB free in %s, %d MiB needed", free>>20, r.dir(), MinFreeBytes>>20)
		}
	}
	tmp, err := os.MkdirTemp(r.dir(), ".stage-")
	if err != nil {
		return "", fail("stage_failed", "%v", err)
	}
	defer os.RemoveAll(tmp)
	archive := filepath.Join(tmp, "archive")
	f, err := os.Create(archive)
	if err != nil {
		return "", fail("stage_failed", "%v", err)
	}
	h := sha256.New()
	err = fetch(ctx, art.Name, art.SHA256, io.MultiWriter(f, h))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fail("artifact_fetch_failed", "%v", err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, art.SHA256) {
		return "", fail("sha256_mismatch", "%s: got %s, the manifest pins %s", art.Name, got, art.SHA256)
	}
	bin := filepath.Join(tmp, binaryName)
	if err := extract(archive, art.BinaryPath, bin); err != nil {
		return "", fail("artifact_unpack_failed", "%v", err)
	}
	os.Remove(archive)
	if err := selinux.LabelProgram(bin); err != nil {
		r.Log.Warn("could not give the new Agent SELinux's type for programs", "binary", bin, "err", err)
	}
	if err := r.check(ctx, bin, version); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(tmp, "archive.sha256"), []byte(strings.ToLower(art.SHA256)+"\n"), 0o600); err != nil {
		return "", fail("stage_failed", "%v", err)
	}
	if err := os.Chmod(tmp, 0o700); err != nil {
		return "", fail("stage_failed", "%v", err)
	}
	os.RemoveAll(r.releaseDir(version)) // a release staged in part
	if err := os.Rename(tmp, r.releaseDir(version)); err != nil {
		return "", fail("stage_failed", "%v", err)
	}
	return r.Binary(version), nil
}

// staged reports whether a release came from the archive with this
// SHA-256 and its binary is still there.
func (r *Releases) staged(version, archiveSHA string) bool {
	b, err := os.ReadFile(filepath.Join(r.releaseDir(version), "archive.sha256"))
	return err == nil && strings.EqualFold(strings.TrimSpace(string(b)), archiveSHA) && exists(r.Binary(version))
}

// check runs a staged binary's version command, which must print the
// version alone: a binary that does not run here, or is another release,
// is never switched to.
func (r *Releases) check(ctx context.Context, bin, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").Output()
	if got := strings.TrimSpace(string(out)); err != nil || got != version {
		detail := fmt.Sprintf("the staged binary says %q", got)
		if err != nil {
			detail = fmt.Sprintf("the staged binary does not run here: %v", err)
		}
		return fail("agent_check_failed", "%s, want %s", detail, version)
	}
	return nil
}

// Switch makes a staged release current and the running one previous,
// records the start of probation and returns the binary to hand over to.
// An Agent that runs from a plain file first copies itself into agent/, so
// that it can be switched back to.
func (r *Releases) Switch(operationID, version string, probation time.Duration) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if probation <= 0 {
		probation = DefaultProbation
	}
	if !exists(r.Binary(version)) {
		return "", fail("stage_failed", "Agent %s is not staged", version)
	}
	if err := r.keepRunning(); err != nil {
		return "", fail("stage_failed", "could not keep the running Agent for a rollback: %v", err)
	}
	now := r.now()
	rec := &Record{OperationID: operationID, Kind: KindUpgrade, From: r.Version, To: version, Stage: StageProbation,
		SwitchedAt: now, Until: now.Add(probation)}
	if err := r.save(rec); err != nil {
		return "", fail("stage_failed", "%v", err)
	}
	if err := swapLink(r.link("previous"), r.Version); err != nil {
		return "", fail("stage_failed", "%v", err)
	}
	if err := swapLink(r.link("current"), version); err != nil {
		return "", fail("stage_failed", "%v", err)
	}
	return r.Binary(version), nil
}

// keepRunning makes sure the running release has its directory in agent/,
// copying the running binary there when it runs from elsewhere.
func (r *Releases) keepRunning() error {
	if exists(r.Binary(r.Version)) {
		return nil
	}
	exe := os.Executable
	if r.Executable != nil {
		exe = r.Executable
	}
	self, err := exe()
	if err != nil {
		return err
	}
	src, err := os.Open(self)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.MkdirTemp(r.dir(), ".keep-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	dst, err := os.OpenFile(filepath.Join(tmp, binaryName), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o700); err != nil {
		return err
	}
	return os.Rename(tmp, r.releaseDir(r.Version))
}

// Confirm ends probation for the running release and deletes every release
// but it and the one kept for a rollback. A confirmation that arrives again
// is answered the same way.
func (r *Releases) Confirm(version string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.Record()
	if version != r.Version || rec == nil || rec.To != r.Version || rec.Kind != KindUpgrade ||
		(rec.Stage != StageProbation && rec.Stage != StageConfirmed) {
		return fail("not_on_probation", "Agent %s is running, not on probation for %s", r.Version, version)
	}
	if rec.Stage == StageProbation {
		rec.Stage, rec.Reported = StageConfirmed, true
		if err := r.save(rec); err != nil {
			return err
		}
	}
	r.prune()
	return nil
}

// prune deletes the releases that are neither current nor previous.
func (r *Releases) prune() {
	keep := []string{r.Current(), r.target("previous")}
	entries, _ := os.ReadDir(r.dir())
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || slices.Contains(keep, e.Name()) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(r.dir(), e.Name())); err != nil {
			r.Log.Warn("could not delete an old Agent release", "release", e.Name(), "err", err)
		}
	}
}

// Requested switches to the release kept for a rollback, on the control
// plane's request, and returns its binary. want, when set, must be that
// release. A revoked release is refused.
func (r *Releases) Requested(ctx context.Context, operationID, want string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	prev := r.Previous()
	if prev == "" {
		return "", fail("no_previous_version", "this Host keeps no Agent release to go back to")
	}
	if want != "" && want != prev {
		return "", fail("no_previous_version", "this Host keeps Agent %s, not %s", prev, want)
	}
	revoked, err := state.RememberRevoked(r.StateDir, nil)
	if err != nil {
		return "", fail("revoked_list_unwritable", "%v", err)
	}
	if rv, ok := manifest.IsRevoked(revoked, Component, prev, r.archiveSHA(prev)); ok {
		detail := Component + " " + prev
		if rv.Reason != "" {
			detail += ": " + rv.Reason
		}
		return "", fail("build_revoked", "%s", detail)
	}
	if err := r.check(ctx, r.Binary(prev), prev); err != nil {
		return "", err
	}
	rec := &Record{OperationID: operationID, Kind: KindRollback, From: r.Version, To: prev, Stage: StageRolledBack,
		SwitchedAt: r.now(), ErrorCode: "rollback_requested", ErrorDetail: "the control plane asked for the kept release"}
	if err := r.save(rec); err != nil {
		return "", err
	}
	if err := swapLink(r.link("current"), prev); err != nil {
		return "", err
	}
	os.Remove(r.link("previous"))
	return r.Binary(prev), nil
}

func (r *Releases) archiveSHA(version string) string {
	b, _ := os.ReadFile(filepath.Join(r.releaseDir(version), "archive.sha256"))
	return strings.TrimSpace(string(b))
}

// Unreported returns the outcome of a rollback that the running release
// has not reported yet: the release left and why.
func (r *Releases) Unreported() *Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.Record()
	if rec == nil || rec.Reported || rec.Stage != StageRolledBack || rec.Running() != r.Version {
		return nil
	}
	return rec
}

// MarkReported records that the control plane has the outcome of the
// operation.
func (r *Releases) MarkReported(operationID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec := r.Record(); rec != nil && rec.OperationID == operationID && !rec.Reported {
		rec.Reported = true
		if err := r.save(rec); err != nil {
			r.Log.Warn("could not record that the upgrade's outcome was reported", "err", err)
		}
	}
}

func swapLink(link, target string) error {
	tmp := link + ".new"
	os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, link)
}

func extract(archive, member, dst string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	want := filepath.Clean(strings.TrimPrefix(member, "./"))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("%s not found in the archive", member)
		}
		if err != nil {
			return err
		}
		if filepath.Clean(strings.TrimPrefix(hdr.Name, "./")) != want || hdr.Typeflag != tar.TypeReg {
			continue
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, io.LimitReader(tr, 512<<20)); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	}
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// VersionLess orders Agent versions as semantic versions: 1.0.0-alpha.1
// comes before 1.0.0-alpha.2, which comes before 1.0.0. Build metadata
// after + is ignored.
func VersionLess(a, b string) bool {
	a, _, _ = strings.Cut(a, "+")
	b, _, _ = strings.Cut(b, "+")
	ac, ap, _ := strings.Cut(a, "-")
	bc, bp, _ := strings.Cut(b, "-")
	if c := slices.Compare(numbers(ac), numbers(bc)); c != 0 {
		return c < 0
	}
	switch {
	case ap == bp:
		return false
	case ap == "":
		return false
	case bp == "":
		return true
	}
	as, bs := strings.Split(ap, "."), strings.Split(bp, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		if as[i] == bs[i] {
			continue
		}
		an, aerr := strconv.Atoi(as[i])
		bn, berr := strconv.Atoi(bs[i])
		switch {
		case aerr == nil && berr == nil:
			return an < bn
		case aerr == nil:
			return true // numeric identifiers come first
		case berr == nil:
			return false
		}
		return as[i] < bs[i]
	}
	return len(as) < len(bs)
}

func numbers(core string) []int {
	n := make([]int, 3)
	for i, p := range strings.SplitN(core, ".", 3) {
		n[i], _ = strconv.Atoi(p)
	}
	return n
}
