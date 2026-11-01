// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/packet-boats/catboat-agent/internal/state"
	"github.com/packet-boats/catboat-agent/manifest"
)

// script is an Agent binary that only knows its version, which is all
// staging runs.
func script(version string) string { return fmt.Sprintf("#!/bin/sh\necho %s\n", version) }

type release struct {
	version string
	says    string // what its binary prints; version when empty
}

func (r release) dir() string {
	return "catboat-agent-" + r.version + "-" + runtime.GOOS + "-" + runtime.GOARCH
}
func (r release) name() string { return r.dir() + ".tar.gz" }

func (r release) archive(t *testing.T) []byte {
	t.Helper()
	says := r.says
	if says == "" {
		says = r.version
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := script(says)
	for _, f := range []struct{ name, body string }{{r.dir() + "/LICENSE", "license"}, {r.dir() + "/catboat-agent", body}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o755, Size: int64(len(f.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(f.body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

type fixture struct {
	t       *testing.T
	key     ed25519.PrivateKey
	trusted []ed25519.PublicKey
	state   string
	exe     string // the running binary, a plain file outside agent/
	now     time.Time
	served  map[string][]byte
	fetches int
}

func newFixture(t *testing.T) *fixture {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, key: key, trusted: []ed25519.PublicKey{pub}, state: t.TempDir(),
		now: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC), served: map[string][]byte{}}
	f.exe = filepath.Join(t.TempDir(), "catboat-agent")
	f.install("1.0.0")
	return f
}

// install puts a plain binary of version where the running Agent is.
func (f *fixture) install(version string) {
	if err := os.WriteFile(f.exe, []byte(script(version)), 0o755); err != nil {
		f.t.Fatal(err)
	}
}

// releases is the Agent of version running from path.
func (f *fixture) releases(version string) *Releases {
	return &Releases{StateDir: f.state, Version: version, Log: slog.New(slog.DiscardHandler),
		Executable: func() (string, error) { return f.exe, nil }, Now: func() time.Time { return f.now }}
}

// manifest signs a manifest of the Agent's releases, serving their archives.
func (f *fixture) manifest(engine string, rels []release, revoked []manifest.Revocation) ([]byte, []byte) {
	f.t.Helper()
	m := manifest.Manifest{Schema: manifest.SchemaVersion, Engine: engine, IssuedAt: time.Unix(0, 0).UTC(), Revoked: revoked}
	for _, r := range rels {
		a := r.archive(f.t)
		f.served[r.name()] = a
		m.Releases = append(m.Releases, manifest.Release{Version: r.version, Artifacts: []manifest.Artifact{{
			OS: runtime.GOOS, Arch: runtime.GOARCH, Name: r.name(), SHA256: sum(a), BinaryPath: r.dir() + "/catboat-agent",
		}}})
	}
	raw, err := json.Marshal(m)
	if err != nil {
		f.t.Fatal(err)
	}
	return raw, manifest.Sign(raw, f.key)
}

func (f *fixture) fetch(_ context.Context, name, _ string, w io.Writer) error {
	f.fetches++
	b, ok := f.served[name]
	if !ok {
		return errors.New("no such artifact")
	}
	_, err := w.Write(b)
	return err
}

// stage stages version from a manifest offering it.
func (f *fixture) stage(running, version string) (string, error) {
	raw, sig := f.manifest(Component, []release{{version: version}}, nil)
	return f.releases(running).Stage(context.Background(), version, "", raw, sig, f.trusted, f.fetch)
}

// upgrade stages and switches from running to version.
func (f *fixture) upgrade(running, version string) {
	f.t.Helper()
	if _, err := f.stage(running, version); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.releases(running).Switch("op-"+version, version, time.Minute); err != nil {
		f.t.Fatal(err)
	}
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return "other: " + err.Error()
	}
	return ""
}

func TestStageChecksAndStagesOnce(t *testing.T) {
	f := newFixture(t)
	r := f.releases("1.0.0")
	bin, err := f.stage("1.0.0", "1.1.0")
	if err != nil {
		t.Fatal(err)
	}
	if bin != r.Binary("1.1.0") {
		t.Fatalf("staged %s, want %s", bin, r.Binary("1.1.0"))
	}
	if b, _ := os.ReadFile(bin); string(b) != script("1.1.0") {
		t.Fatalf("staged binary is %q", b)
	}
	if r.Current() != "" {
		t.Fatal("staging switched the release")
	}
	// Staged again, it is checked, not fetched.
	if _, err := f.stage("1.0.0", "1.1.0"); err != nil || f.fetches != 1 {
		t.Fatalf("second stage: err %v, %d fetches", err, f.fetches)
	}
	if entries, _ := filepath.Glob(filepath.Join(f.state, "agent", ".stage-*")); len(entries) != 0 {
		t.Fatalf("staging left %v", entries)
	}
}

func TestStageRefuses(t *testing.T) {
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, tc := range []struct {
		name    string
		version string
		cp      string
		mod     func(f *fixture) ([]byte, []byte)
		free    uint64
		want    string
	}{
		{name: "older", version: "0.9.0", want: "agent_version_not_allowed"},
		{name: "same", version: "1.0.0", want: "agent_version_not_allowed"},
		{name: "newer than the control plane", version: "1.1.0", cp: "1.0.5", want: "agent_version_not_allowed"},
		{name: "signed by another key", version: "1.1.0", mod: func(f *fixture) ([]byte, []byte) {
			raw, sig := f.manifest(Component, []release{{version: "1.1.0"}}, nil)
			f.trusted = []ed25519.PublicKey{other}
			return raw, sig
		}, want: "manifest_signature_invalid"},
		{name: "an engine manifest", version: "1.1.0", mod: func(f *fixture) ([]byte, []byte) {
			return f.manifest("chantey", []release{{version: "1.1.0"}}, nil)
		}, want: "manifest_invalid"},
		{name: "not in the manifest", version: "1.2.0", want: "version_not_in_manifest"},
		{name: "revoked", version: "1.1.0", mod: func(f *fixture) ([]byte, []byte) {
			return f.manifest(Component, []release{{version: "1.0.5"}}, []manifest.Revocation{{
				Component: Component, Version: "1.1.0", SHA256: []string{sum([]byte("x"))}, Reason: "bad"}})
		}, want: "build_revoked"},
		{name: "archive changed", version: "1.1.0", mod: func(f *fixture) ([]byte, []byte) {
			raw, sig := f.manifest(Component, []release{{version: "1.1.0"}}, nil)
			f.served[release{version: "1.1.0"}.name()] = []byte("tampered")
			return raw, sig
		}, want: "sha256_mismatch"},
		{name: "another binary", version: "1.1.0", mod: func(f *fixture) ([]byte, []byte) {
			return f.manifest(Component, []release{{version: "1.1.0", says: "1.0.9"}}, nil)
		}, want: "agent_check_failed"},
		{name: "disk full", version: "1.1.0", free: 10 << 20, want: "insufficient_disk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			raw, sig := f.manifest(Component, []release{{version: "1.1.0"}}, nil)
			if tc.mod != nil {
				raw, sig = tc.mod(f)
			}
			r := f.releases("1.0.0")
			if tc.free > 0 {
				r.FreeBytes = func(string) (uint64, bool) { return tc.free, true }
			}
			_, err := r.Stage(context.Background(), tc.version, tc.cp, raw, sig, f.trusted, f.fetch)
			if code(err) != tc.want {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
			if _, err := os.Stat(r.Binary(tc.version)); err == nil {
				t.Fatal("a refused release was staged")
			}
		})
	}
}

// A build revoked by an earlier manifest stays refused when a later one
// offers it again.
func TestStageRemembersRevokedBuilds(t *testing.T) {
	f := newFixture(t)
	raw, sig := f.manifest(Component, []release{{version: "1.0.5"}}, []manifest.Revocation{{
		Component: Component, Version: "1.1.0", SHA256: []string{sum([]byte("x"))}}})
	r := f.releases("1.0.0")
	if _, err := r.Stage(context.Background(), "1.0.5", "", raw, sig, f.trusted, f.fetch); err != nil {
		t.Fatal(err)
	}
	if _, err := f.stage("1.0.0", "1.1.0"); code(err) != "build_revoked" {
		t.Fatalf("got %v, want build_revoked", err)
	}
}

func TestSwitchKeepsAPlainBinaryAndStartsProbation(t *testing.T) {
	f := newFixture(t)
	if _, err := f.stage("1.0.0", "1.1.0"); err != nil {
		t.Fatal(err)
	}
	r := f.releases("1.0.0")
	bin, err := r.Switch("op1", "1.1.0", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if bin != r.Binary("1.1.0") || r.Current() != "1.1.0" || r.target("previous") != "1.0.0" {
		t.Fatalf("switch gave %s, current %s, previous %s", bin, r.Current(), r.target("previous"))
	}
	if b, _ := os.ReadFile(r.Binary("1.0.0")); string(b) != script("1.0.0") {
		t.Fatal("the running binary was not kept for a rollback")
	}
	rec := r.Record()
	if rec.OperationID != "op1" || rec.Stage != StageProbation || rec.From != "1.0.0" || rec.To != "1.1.0" ||
		!rec.Until.Equal(f.now.Add(2*time.Minute)) {
		t.Fatalf("record %+v", rec)
	}
	// The new release reports its probation and the release kept.
	prev, probation, until := f.releases("1.1.0").Status()
	if prev != "1.0.0" || probation != "1.1.0" || !until.Equal(rec.Until) {
		t.Fatalf("status %s %s %v", prev, probation, until)
	}
	// Another upgrade waits for this one.
	if _, err := f.stage("1.1.0", "1.2.0"); code(err) != "upgrade_in_progress" {
		t.Fatalf("got %v, want upgrade_in_progress", err)
	}
}

func TestLaunchCountsStartsAndSwitchesBack(t *testing.T) {
	f := newFixture(t)
	f.upgrade("1.0.0", "1.1.0")
	for i := 1; i <= MaxStarts; i++ {
		bin, err := f.releases("1.1.0").Launch()
		if err != nil || bin != "" {
			t.Fatalf("start %d: %q, %v", i, bin, err)
		}
	}
	r := f.releases("1.1.0")
	bin, err := r.Launch()
	if err != nil || bin != r.Binary("1.0.0") {
		t.Fatalf("start %d: %q, %v; want the previous release", MaxStarts+1, bin, err)
	}
	if r.Current() != "1.0.0" {
		t.Fatalf("current is %s", r.Current())
	}
	rec := r.Record()
	if rec.Stage != StageRolledBack || rec.ErrorCode != "probation_failed" || rec.Running() != "1.0.0" || rec.Left() != "1.1.0" {
		t.Fatalf("record %+v", rec)
	}
	// The previous release reports it once.
	back := f.releases("1.0.0")
	if bin, _ := back.Launch(); bin != "" {
		t.Fatalf("the previous release handed over to %s", bin)
	}
	if u := back.Unreported(); u == nil || u.OperationID != "op-1.1.0" {
		t.Fatalf("unreported %+v", u)
	}
	back.MarkReported("op-1.1.0")
	if back.Unreported() != nil {
		t.Fatal("reported twice")
	}
	if prev, probation, _ := back.Status(); prev != "" || probation != "" {
		t.Fatalf("status after the rollback: %q %q", prev, probation)
	}
}

func TestLaunchSwitchesBackAfterProbation(t *testing.T) {
	f := newFixture(t)
	f.upgrade("1.0.0", "1.1.0")
	f.now = f.now.Add(time.Minute + time.Second)
	r := f.releases("1.1.0")
	if bin, err := r.Launch(); err != nil || bin != r.Binary("1.0.0") {
		t.Fatalf("got %q, %v", bin, err)
	}
}

func TestRollBackOnProbation(t *testing.T) {
	f := newFixture(t)
	f.upgrade("1.0.0", "1.1.0")
	r := f.releases("1.1.0")
	bin, err := r.RollBack("probation_failed", "the engine does not answer")
	if err != nil || bin != r.Binary("1.0.0") {
		t.Fatalf("got %q, %v", bin, err)
	}
	if rec := r.Record(); rec.ErrorDetail != "the engine does not answer" || rec.Stage != StageRolledBack {
		t.Fatalf("record %+v", rec)
	}
	if _, err := r.RollBack("probation_failed", "again"); code(err) != "not_on_probation" {
		t.Fatalf("got %v", err)
	}
}

func TestLaunchHandsOverFromAnOlderPlainBinary(t *testing.T) {
	f := newFixture(t)
	f.upgrade("1.0.0", "1.1.0")
	r := f.releases("1.0.0")
	if bin, err := r.Launch(); err != nil || bin != r.Binary("1.1.0") {
		t.Fatalf("got %q, %v", bin, err)
	}
	// Not twice in a row.
	t.Setenv(ExecEnv, "1")
	if bin, err := r.Launch(); err != nil || bin != "" {
		t.Fatalf("after a handover: %q, %v", bin, err)
	}
}

func TestLaunchAdoptsANewerPlainBinary(t *testing.T) {
	f := newFixture(t)
	f.upgrade("1.0.0", "1.1.0")
	f.install("1.2.0")
	r := f.releases("1.2.0")
	if bin, err := r.Launch(); err != nil || bin != "" {
		t.Fatalf("got %q, %v", bin, err)
	}
	if r.Current() != "1.2.0" || r.Previous() != "1.1.0" || r.Record() != nil {
		t.Fatalf("current %s, previous %s, record %+v", r.Current(), r.Previous(), r.Record())
	}
	if b, _ := os.ReadFile(r.Binary("1.2.0")); string(b) != script("1.2.0") {
		t.Fatal("the binary installed by hand was not kept")
	}
}

func TestLaunchFinishesAnInterruptedSwitch(t *testing.T) {
	f := newFixture(t)
	f.upgrade("1.0.0", "1.1.0")
	// The process stopped after upgrade.json, before the current link.
	r := f.releases("1.0.0")
	if err := swapLink(r.link("current"), "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if bin, err := r.Launch(); err != nil || bin != "" {
		t.Fatalf("got %q, %v", bin, err)
	}
	if u := r.Unreported(); u == nil || u.ErrorCode != "probation_failed" {
		t.Fatalf("unreported %+v", u)
	}
}

func TestConfirmPrunes(t *testing.T) {
	f := newFixture(t)
	f.upgrade("1.0.0", "1.1.0")
	if err := f.releases("1.1.0").Confirm("1.1.0"); err != nil {
		t.Fatal(err)
	}
	f.upgrade("1.1.0", "1.2.0")
	r := f.releases("1.2.0")
	if err := r.Confirm("1.1.0"); code(err) != "not_on_probation" {
		t.Fatalf("confirming another release: %v", err)
	}
	for range 2 { // a confirmation that arrives again is answered the same
		if err := r.Confirm("1.2.0"); err != nil {
			t.Fatal(err)
		}
	}
	if rec := r.Record(); rec.Stage != StageConfirmed || !rec.Reported {
		t.Fatalf("record %+v", rec)
	}
	if _, err := os.Stat(r.releaseDir("1.0.0")); !os.IsNotExist(err) {
		t.Fatalf("1.0.0 was kept: %v", err)
	}
	if r.Previous() != "1.1.0" {
		t.Fatalf("previous %q", r.Previous())
	}
	if prev, probation, _ := r.Status(); prev != "1.1.0" || probation != "" {
		t.Fatalf("status %q %q", prev, probation)
	}
	// Probation is over: further starts are ordinary.
	f.now = f.now.Add(time.Hour)
	if bin, err := r.Launch(); bin != "" || err != nil {
		t.Fatalf("launch after confirm: %q, %v", bin, err)
	}
}

func TestRequestedRollback(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	if _, err := f.releases("1.0.0").Requested(ctx, "op", ""); code(err) != "no_previous_version" {
		t.Fatalf("never upgraded: %v", err)
	}
	f.upgrade("1.0.0", "1.1.0")
	r := f.releases("1.1.0")
	if err := r.Confirm("1.1.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Requested(ctx, "op", "0.9.0"); code(err) != "no_previous_version" {
		t.Fatalf("another release: %v", err)
	}
	bin, err := r.Requested(ctx, "op2", "1.0.0")
	if err != nil || bin != r.Binary("1.0.0") || r.Current() != "1.0.0" {
		t.Fatalf("got %q, %v, current %s", bin, err, r.Current())
	}
	back := f.releases("1.0.0")
	if u := back.Unreported(); u == nil || u.ErrorCode != "rollback_requested" || u.Left() != "1.1.0" || u.Running() != "1.0.0" {
		t.Fatalf("unreported %+v", u)
	}
	if _, err := back.Requested(ctx, "op3", ""); code(err) != "no_previous_version" {
		t.Fatalf("a second rollback: %v", err)
	}
}

func TestRequestedRollbackRefusesARevokedRelease(t *testing.T) {
	f := newFixture(t)
	f.upgrade("1.0.0", "1.1.0")
	r := f.releases("1.1.0")
	if err := r.Confirm("1.1.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := state.RememberRevoked(f.state, []manifest.Revocation{{Component: Component, Version: "1.0.0",
		SHA256: []string{sum([]byte("x"))}, Reason: "leaks keys"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Requested(context.Background(), "op", ""); code(err) != "build_revoked" {
		t.Fatalf("got %v", err)
	}
	if r.Current() != "1.1.0" {
		t.Fatal("switched to a revoked release")
	}
}

func TestVersionLess(t *testing.T) {
	ordered := []string{"0.0.0-dev", "0.0.0-mvp.3", "0.9.0", "1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10",
		"1.0.0-beta", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.2.0", "1.10.0", "2.0.0"}
	for i, a := range ordered {
		for j, b := range ordered {
			if got := VersionLess(a, b); got != (i < j) {
				t.Errorf("VersionLess(%s, %s) = %v", a, b, got)
			}
		}
	}
	if VersionLess("1.0.0+a", "1.0.0+b") {
		t.Error("build metadata counted")
	}
}
