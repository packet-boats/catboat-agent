// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/auditlog"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
	"github.com/packet-boats/catboat-agent/internal/latency"
	"github.com/packet-boats/catboat-agent/internal/state"
	"github.com/packet-boats/catboat-agent/internal/usage"
)

func removalAgent(t *testing.T) *Agent {
	dir := t.TempDir()
	for _, p := range []string{"enrollment.json", "agent.key", "agent.crt", "usage.json", "audit-queue.json", "releases/3-abc/config.json",
		"engines/1.14.4/chantey", "certificates/6f0c1a9e/key.pem"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	log := slog.New(slog.DiscardHandler)
	a := &Agent{StateDir: dir, Log: log, dir: &state.Dir{Path: dir}, enr: &state.Enrollment{HostID: "h1"},
		driver: &singbox.Driver{StateDir: dir, Log: log}, audit: &auditlog.Log{Dir: dir, Log: log},
		latency: &latency.Responder{Log: log}}
	a.usage = &usage.Service{StateDir: dir, Log: log, Audit: a.audit, Interfaces: []string{"none"}}
	if err := a.usage.Open(a.driver); err != nil {
		t.Fatal(err)
	}
	return a
}

// A removed Host's Agent deletes everything in its state directory but the
// marker, says whether its usage was acknowledged, and does not start again.
func TestDecommission(t *testing.T) {
	usageDrainTimeout = 50 * time.Millisecond
	a := removalAgent(t)
	decommission := func(host string) *agentv1.Decommissioned {
		return a.dispatch(context.Background(), &agentv1.ControllerEnvelope{OperationId: "op",
			Body: &agentv1.ControllerEnvelope_Decommission{Decommission: &agentv1.Decommission{HostId: host}}}).GetDecommissioned()
	}
	if d := decommission("h2"); d.Result != agentv1.Result_RESULT_FAILED || d.ErrorDetail == "" || a.removed.Load() {
		t.Fatalf("another Host's removal: %v", d)
	}
	if _, err := os.Stat(filepath.Join(a.StateDir, "enrollment.json")); err != nil {
		t.Fatalf("another Host's removal deleted state: %v", err)
	}
	var logs strings.Builder
	a.Log = slog.New(slog.NewTextHandler(&logs, nil))
	d := decommission("h1")
	if d.Result != agentv1.Result_RESULT_OK || d.HostId != "h1" || !d.UsageReported || !a.removed.Load() {
		t.Fatalf("removal: %v", d)
	}
	// The Agent is named by its full path: a root shell from sudo -i on
	// Rocky Linux and AlmaLinux has no /usr/local/bin in its PATH.
	if !strings.Contains(logs.String(), "run /usr/local/bin/catboat-agent uninstall to remove the Agent itself") {
		t.Errorf("log: %s", logs.String())
	}
	left, _ := os.ReadDir(a.StateDir)
	if len(left) != 1 || left[0].Name() != Marker {
		t.Errorf("left in the state directory: %v", left)
	}
	if !Decommissioned(a.StateDir) {
		t.Error("no marker")
	}
	next := &Agent{StateDir: a.StateDir, Log: a.Log}
	if err := next.Run(context.Background()); !errors.Is(err, ErrDecommissioned) {
		t.Errorf("a restarted Agent: %v", err)
	}
}

// Usage that was never acknowledged is reported as such, and deleted.
func TestDecommissionUnreportedUsage(t *testing.T) {
	usageDrainTimeout = 50 * time.Millisecond
	a := removalAgent(t)
	a.usage.Interfaces = nil // every interface but lo: something is queued
	if err := a.usage.Poll(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	d := a.dispatch(context.Background(), &agentv1.ControllerEnvelope{OperationId: "op",
		Body: &agentv1.ControllerEnvelope_Decommission{Decommission: &agentv1.Decommission{HostId: "h1"}}}).GetDecommissioned()
	if d.Result != agentv1.Result_RESULT_OK || d.UsageReported {
		t.Errorf("removal with usage queued: %v", d)
	}
	if _, err := os.Stat(filepath.Join(a.StateDir, "usage.json")); !os.IsNotExist(err) {
		t.Errorf("usage.json after removal: %v", err)
	}
}

// Only the refusal that says the Host was removed counts.
func TestRefusedAsRemoved(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{status.Error(codes.PermissionDenied, agentv1.DecommissionedStatus), true},
		{status.Error(codes.PermissionDenied, "invalid enrollment token"), false},
		{status.Error(codes.Unauthenticated, agentv1.DecommissionedStatus), false},
		{errors.New(agentv1.DecommissionedStatus), false},
		{nil, false},
	} {
		if got := refusedAsRemoved(c.err); got != c.want {
			t.Errorf("%v: %v, want %v", c.err, got, c.want)
		}
	}
}

// An Agent that was never enrolled says how to enroll it, by the Agent's
// full path.
func TestRunNotEnrolled(t *testing.T) {
	a := &Agent{StateDir: t.TempDir(), Log: slog.New(slog.DiscardHandler)}
	err := a.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not enrolled (run /usr/local/bin/catboat-agent enroll first)") {
		t.Fatalf("Run: %v", err)
	}
}
