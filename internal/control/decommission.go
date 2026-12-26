// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/uninstall"
)

// ErrDecommissioned is what Run returns once the Host was removed from
// Catboat and the Agent cleaned up. The Agent does not start again.
var ErrDecommissioned = errors.New("this Host was removed from Catboat")

// Marker is the file left in the state directory once the Host was removed.
// An Agent that finds it does not start; catboat-agent uninstall removes it
// with the rest.
const Marker = "decommissioned"

// usageDrainTimeout is how long a removed Host's Agent waits for the
// control plane to acknowledge the usage it still holds.
var usageDrainTimeout = 30 * time.Second

// Decommissioned reports whether the state directory says the Host was
// removed.
func Decommissioned(stateDir string) bool {
	_, err := os.Stat(filepath.Join(stateDir, Marker))
	return err == nil
}

// refusedAsRemoved reports whether the control plane refused the Agent
// because its Host was removed. No other refusal makes the Agent delete
// anything.
func refusedAsRemoved(err error) bool {
	st, ok := status.FromError(err)
	return ok && st.Code() == codes.PermissionDenied && st.Message() == agentv1.DecommissionedStatus
}

// decommission stops the engine, waits until its usage is reported and
// deletes what Catboat put on the Host, then answers; the worker stops the
// Agent once the answer is sent.
func (a *Agent) decommission(ctx context.Context, m *agentv1.Decommission) *agentv1.AgentEnvelope {
	out := &agentv1.Decommissioned{HostId: m.HostId, Result: agentv1.Result_RESULT_OK}
	reply := &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_Decommissioned{Decommissioned: out}}
	if m.HostId != a.enr.HostID {
		out.Result, out.ErrorDetail = agentv1.Result_RESULT_FAILED, "this Agent belongs to another Host"
		return reply
	}
	a.Log.Warn("this Host was removed from Catboat; stopping the engine and deleting what Catboat put here")
	if err := a.usage.Poll(ctx, false); err != nil {
		a.Log.Debug("last usage reading skipped", "err", err)
	}
	a.driver.Stop() // after its final snapshots
	out.UsageReported = a.usage.Drain(ctx, usageDrainTimeout)
	if !out.UsageReported {
		a.Log.Warn("the control plane did not acknowledge all the usage this Host held; it is deleted anyway")
	}
	if err := a.cleanup(); err != nil {
		out.Result, out.ErrorDetail = agentv1.Result_RESULT_FAILED, err.Error()
	}
	a.removed.Store(true)
	return reply
}

// cleanupRefused cleans up after the control plane refused the Agent as
// removed: the Host was removed while the Agent was offline, or before it
// answered. Its usage can no longer be reported.
func (a *Agent) cleanupRefused() {
	a.Log.Warn("the control plane says this Host was removed from Catboat; stopping the engine and deleting what Catboat put here")
	a.driver.Stop()
	a.usage.Drain(context.Background(), 0)
	if err := a.cleanup(); err != nil {
		a.Log.Error("could not delete everything", "err", err)
	}
}

// cleanup deletes the state directory's contents, which is everything
// Catboat put on the Host but the Agent's program and service files: the
// engine binaries, configurations and log, the certificates and keys, the
// usage, audit and device source queues, and the Agent's identity and
// enrollment. The engine is stopped first. A service that was taken over can
// start again. The marker stays.
func (a *Agent) cleanup() error {
	a.driver.LetServicesGo()
	a.audit.Close()
	a.sources.Close()
	a.latency.Close()
	marker := filepath.Join(a.StateDir, Marker)
	if err := os.WriteFile(marker, []byte(fmt.Sprintf("host %s removed from Catboat at %s\n", a.enr.HostID, time.Now().UTC().Format(time.RFC3339))), 0o600); err != nil {
		return fmt.Errorf("could not write %s: %w", marker, err)
	}
	entries, err := os.ReadDir(a.StateDir)
	if err != nil {
		return err
	}
	var failed []string
	for _, e := range entries {
		if e.Name() == Marker {
			continue
		}
		p := filepath.Join(a.StateDir, e.Name())
		if err := os.RemoveAll(p); err != nil {
			a.Log.Error("could not delete", "path", p, "err", err)
			failed = append(failed, p)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("could not delete %s", strings.Join(failed, ", "))
	}
	a.Log.Info("deleted what Catboat put on this Host; run "+uninstall.Binary+" uninstall to remove the Agent itself", "state_dir", a.StateDir)
	return nil
}
