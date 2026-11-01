// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package control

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

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/auditlog"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
	"github.com/packet-boats/catboat-agent/internal/selfupdate"
	"github.com/packet-boats/catboat-agent/internal/state"
	"github.com/packet-boats/catboat-agent/manifest"
)

// agentRelease is a release archive of the Agent whose binary only prints
// its version, and a manifest offering it signed with key.
func agentRelease(t *testing.T, key ed25519.PrivateKey, version string) (raw, sig, archive []byte, name string) {
	t.Helper()
	dir := fmt.Sprintf("catboat-agent-%s-%s-%s", version, runtime.GOOS, runtime.GOARCH)
	body := "#!/bin/sh\necho " + version + "\n"
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: dir + "/catboat-agent", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
	tw.Write([]byte(body))
	tw.Close()
	gz.Close()
	sum := sha256.Sum256(buf.Bytes())
	m := manifest.Manifest{Schema: manifest.SchemaVersion, Engine: selfupdate.Component, IssuedAt: time.Unix(0, 0).UTC(),
		Releases: []manifest.Release{{Version: version, Artifacts: []manifest.Artifact{{OS: runtime.GOOS, Arch: runtime.GOARCH,
			Name: dir + ".tar.gz", SHA256: hex.EncodeToString(sum[:]), BinaryPath: dir + "/catboat-agent"}}}}}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw, manifest.Sign(raw, key), buf.Bytes(), dir + ".tar.gz"
}

// upgradeAgentAt is an Agent of version on a Host whose state is in dir,
// installed by hand from exe.
func upgradeAgentAt(t *testing.T, dir, exe, version string, trusted []ed25519.PublicKey) *Agent {
	log := slog.New(slog.DiscardHandler)
	a := &Agent{Log: log, Version: version, TrustedKeys: trusted, dir: &state.Dir{Path: dir},
		enr: &state.Enrollment{HostID: "h1"}, audit: &auditlog.Log{Dir: dir, Log: log}, ctl: &state.Controller{},
		driver: &singbox.Driver{StateDir: dir, Log: log}, done: make(chan struct{})}
	a.releases = &selfupdate.Releases{StateDir: dir, Version: version, Log: log,
		Executable: func() (string, error) { return exe, nil }}
	return a
}

func upgradeOf(env *agentv1.AgentEnvelope) *agentv1.AgentUpgradeEvent { return env.GetAgentUpgrade() }

func TestUpgradeAgent(t *testing.T) {
	ctx := context.Background()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	trusted := []ed25519.PublicKey{pub}
	dir := t.TempDir()
	exe := filepath.Join(t.TempDir(), "catboat-agent")
	os.WriteFile(exe, []byte("#!/bin/sh\necho 1.0.0\n"), 0o755)
	raw, sig, archive, name := agentRelease(t, key, "1.1.0")

	old := upgradeAgentAt(t, dir, exe, "1.0.0", trusted)
	fetches := 0
	old.fetcher = func(_ context.Context, n, _ string, w io.Writer) error {
		fetches++
		if n != name {
			return errors.New("no such artifact")
		}
		_, err := w.Write(archive)
		return err
	}
	up := &agentv1.ControllerEnvelope{OperationId: "op-up", Body: &agentv1.ControllerEnvelope_UpgradeAgent{UpgradeAgent: &agentv1.AgentUpgrade{
		Version: "1.1.0", Manifest: raw, ManifestSignature: sig, ProbationSeconds: 120, ControlPlaneVersion: "1.1.0"}}}

	// Refused: a version the control plane is older than.
	refused := &agentv1.ControllerEnvelope{OperationId: "op-new", Body: &agentv1.ControllerEnvelope_UpgradeAgent{UpgradeAgent: &agentv1.AgentUpgrade{
		Version: "1.1.0", Manifest: raw, ManifestSignature: sig, ControlPlaneVersion: "1.0.0"}}}
	if ev := upgradeOf(old.dispatch(ctx, refused)); ev.Stage != agentv1.AgentUpgradeEvent_REJECTED || ev.ErrorCode != "agent_version_not_allowed" {
		t.Fatalf("got %v", ev)
	}
	if old.handover.Load() != nil {
		t.Fatal("a refused upgrade hands over")
	}

	ev := upgradeOf(old.dispatch(ctx, up))
	if ev.Stage != agentv1.AgentUpgradeEvent_RESTARTING || ev.FromVersion != "1.0.0" || ev.ToVersion != "1.1.0" {
		t.Fatalf("got %v", ev)
	}
	// Sent again while it ran: answered the same, not staged again.
	if ev := upgradeOf(old.dispatch(ctx, up)); ev.Stage != agentv1.AgentUpgradeEvent_RESTARTING || fetches != 1 {
		t.Fatalf("the upgrade sent again: %v, %d fetches", ev, fetches)
	}
	h := old.handover.Load()
	if h == nil || h.Binary != filepath.Join(dir, "agent", "1.1.0", "catboat-agent") {
		t.Fatalf("hand over %+v", h)
	}

	// The new release on probation reports it, and the heartbeat says so.
	next := upgradeAgentAt(t, dir, exe, "1.1.0", trusted)
	if ev := upgradeOf(next.dispatch(ctx, up)); ev.Stage != agentv1.AgentUpgradeEvent_PROBATION {
		t.Fatalf("the upgrade sent again: %v", ev)
	}
	rel := next.agentRelease()
	if rel.PreviousVersion != "1.0.0" || rel.ProbationVersion != "1.1.0" || rel.ProbationUntil == nil {
		t.Fatalf("heartbeat %v", rel)
	}

	confirm := &agentv1.ControllerEnvelope{OperationId: "op-confirm", Body: &agentv1.ControllerEnvelope_ConfirmAgentUpgrade{
		ConfirmAgentUpgrade: &agentv1.AgentUpgradeConfirm{Version: "1.1.0"}}}
	for range 2 {
		if ev := upgradeOf(next.dispatch(ctx, confirm)); ev.Stage != agentv1.AgentUpgradeEvent_CONFIRMED || ev.FromVersion != "1.0.0" {
			t.Fatalf("confirm: %v", ev)
		}
	}
	if rel := next.agentRelease(); rel.ProbationVersion != "" || rel.PreviousVersion != "1.0.0" {
		t.Fatalf("heartbeat after confirm %v", rel)
	}
	count := map[string]int{}
	for _, e := range next.audit.Pending(10) {
		count[e.Action]++
	}
	if count["agent.upgrade"] != 1 || count["agent.upgrade_confirmed"] != 1 {
		t.Fatalf("audit %v", count)
	}

	// Back to the release kept, on request.
	back := &agentv1.ControllerEnvelope{OperationId: "op-back", Body: &agentv1.ControllerEnvelope_RollbackAgent{
		RollbackAgent: &agentv1.AgentRollback{Version: "1.0.0"}}}
	if ev := upgradeOf(next.dispatch(ctx, back)); ev.Stage != agentv1.AgentUpgradeEvent_RESTARTING || ev.ToVersion != "1.0.0" {
		t.Fatalf("rollback: %v", ev)
	}
	if h := next.handover.Load(); h == nil || h.Binary != filepath.Join(dir, "agent", "1.0.0", "catboat-agent") {
		t.Fatalf("hand over %+v", h)
	}
	prev := upgradeAgentAt(t, dir, exe, "1.0.0", trusted)
	rec := prev.releases.Unreported()
	if rec == nil {
		t.Fatal("the rollback is not reported")
	}
	ev = upgradeOf(prev.recordEvent(rec))
	if ev.Stage != agentv1.AgentUpgradeEvent_ROLLED_BACK || ev.FromVersion != "1.1.0" || ev.ToVersion != "1.0.0" || ev.ErrorCode != "rollback_requested" {
		t.Fatalf("reported %v", ev)
	}
	if ev := upgradeOf(prev.dispatch(ctx, back)); ev.Stage != agentv1.AgentUpgradeEvent_ROLLED_BACK {
		t.Fatalf("the rollback sent again: %v", ev)
	}
}

// A release on probation whose engine does not serve switches back.
func TestProbationFailsWithoutTheEngine(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	exe := filepath.Join(t.TempDir(), "catboat-agent")
	os.WriteFile(exe, []byte("#!/bin/sh\necho 1.0.0\n"), 0o755)
	raw, sig, archive, _ := agentRelease(t, key, "1.1.0")
	r := &selfupdate.Releases{StateDir: dir, Version: "1.0.0", Log: slog.New(slog.DiscardHandler),
		Executable: func() (string, error) { return exe, nil }}
	fetch := func(_ context.Context, _, _ string, w io.Writer) error { _, err := w.Write(archive); return err }
	if _, err := r.Stage(context.Background(), "1.1.0", "", raw, sig, []ed25519.PublicKey{pub}, fetch); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Switch("op", "1.1.0", time.Hour); err != nil {
		t.Fatal(err)
	}
	// The current release names an engine that does not run.
	os.MkdirAll(filepath.Join(dir, "releases", "1"), 0o755)
	os.Symlink(filepath.Join(dir, "releases", "1"), filepath.Join(dir, "current"))

	defer func(w time.Duration) { probationCheckWindow = w }(probationCheckWindow)
	probationCheckWindow = 0
	a := upgradeAgentAt(t, dir, exe, "1.1.0", nil)
	a.startProbation(context.Background())
	select {
	case <-a.done:
	case <-time.After(5 * time.Second):
		t.Fatal("probation did not fail")
	}
	h := a.handover.Load()
	if h == nil || h.Binary != filepath.Join(dir, "agent", "1.0.0", "catboat-agent") {
		t.Fatalf("hand over %+v", h)
	}
	if rec := a.releases.Record(); rec.Stage != selfupdate.StageRolledBack || rec.ErrorCode != "probation_failed" {
		t.Fatalf("record %+v", rec)
	}
}
