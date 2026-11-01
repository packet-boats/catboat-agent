// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/selfupdate"
)

// HandOver is what Run returns when the Agent must replace itself with
// another of its releases: after an upgrade, after a rollback the control
// plane asked for, or when a release on probation fails. The caller runs
// Binary in place of this process, with the same arguments, once Run has
// returned and the engine was left running.
type HandOver struct {
	Binary string
	Reason string
}

func (h *HandOver) Error() string { return "hand over to " + h.Binary + ": " + h.Reason }

// probationCheckWindow is how long an Agent on probation waits for the
// engine to serve before it switches back.
var probationCheckWindow = time.Minute

type upgradeStage = agentv1.AgentUpgradeEvent_Stage

func upgradeEvent(stage upgradeStage, from, to string, err error) *agentv1.AgentEnvelope {
	ev := &agentv1.AgentUpgradeEvent{Stage: stage, FromVersion: from, ToVersion: to}
	if err != nil {
		var e *selfupdate.Error
		if errors.As(err, &e) {
			ev.ErrorCode, ev.ErrorDetail = e.Code, e.Detail
		} else {
			ev.ErrorCode, ev.ErrorDetail = "stage_failed", err.Error()
		}
	}
	return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_AgentUpgrade{AgentUpgrade: ev}}
}

// recordEvent answers a request this Agent already ran, from its record.
func (a *Agent) recordEvent(rec *selfupdate.Record) *agentv1.AgentEnvelope {
	switch {
	case rec.Stage == selfupdate.StageRolledBack:
		return upgradeEvent(agentv1.AgentUpgradeEvent_ROLLED_BACK, rec.Left(), rec.Running(),
			&selfupdate.Error{Code: rec.ErrorCode, Detail: rec.ErrorDetail})
	case rec.To != a.Version:
		return upgradeEvent(agentv1.AgentUpgradeEvent_RESTARTING, rec.From, rec.To, nil)
	case rec.Stage == selfupdate.StageConfirmed:
		return upgradeEvent(agentv1.AgentUpgradeEvent_CONFIRMED, rec.From, rec.To, nil)
	}
	return upgradeEvent(agentv1.AgentUpgradeEvent_PROBATION, rec.From, rec.To, nil)
}

// upgradeAgent stages a signed release of the Agent, switches to it and
// hands over to it once the answer is sent. The engine keeps running.
func (a *Agent) upgradeAgent(ctx context.Context, op string, m *agentv1.AgentUpgrade) *agentv1.AgentEnvelope {
	if rec := a.releases.Record(); op != "" && rec != nil && rec.OperationID == op && rec.Kind == selfupdate.KindUpgrade {
		return a.recordEvent(rec)
	}
	fetch := a.fetcher
	if fetch == nil {
		fetch = a.fetch
	}
	if _, err := a.releases.Stage(ctx, m.Version, m.ControlPlaneVersion, m.Manifest, m.ManifestSignature, a.TrustedKeys, fetch); err != nil {
		a.Log.Warn("Agent upgrade refused", "version", m.Version, "err", err)
		return upgradeEvent(agentv1.AgentUpgradeEvent_REJECTED, a.Version, m.Version, err)
	}
	staged := upgradeEvent(agentv1.AgentUpgradeEvent_STAGED, a.Version, m.Version, nil)
	staged.OperationId = op
	if err := a.send(staged); err != nil {
		a.Log.Debug("staged event not sent", "err", err)
	}
	bin, err := a.releases.Switch(op, m.Version, time.Duration(m.ProbationSeconds)*time.Second)
	if err != nil {
		a.Log.Error("could not switch to the staged Agent release", "version", m.Version, "err", err)
		return upgradeEvent(agentv1.AgentUpgradeEvent_REJECTED, a.Version, m.Version, err)
	}
	a.Log.Info("switching to a new Agent release; it runs on probation", "from", a.Version, "to", m.Version)
	a.audit.Add("agent.upgrade", "host", a.enr.HostID, "succeeded", "switched to the new release; on probation",
		map[string]any{"operation_id": op, "from_version": a.Version, "to_version": m.Version})
	a.handover.Store(&HandOver{Binary: bin, Reason: "upgrade to " + m.Version})
	return upgradeEvent(agentv1.AgentUpgradeEvent_RESTARTING, a.Version, m.Version, nil)
}

// confirmAgentUpgrade ends probation.
func (a *Agent) confirmAgentUpgrade(m *agentv1.AgentUpgradeConfirm) *agentv1.AgentEnvelope {
	if err := a.releases.Confirm(m.Version); err != nil {
		return upgradeEvent(agentv1.AgentUpgradeEvent_REJECTED, a.Version, m.Version, err)
	}
	rec := a.releases.Record()
	if !a.confirmed.Swap(true) {
		a.Log.Info("the control plane kept this Agent release", "version", a.Version)
		a.audit.Add("agent.upgrade_confirmed", "host", a.enr.HostID, "succeeded", "",
			map[string]any{"operation_id": rec.OperationID, "from_version": rec.From, "to_version": rec.To})
	}
	return upgradeEvent(agentv1.AgentUpgradeEvent_CONFIRMED, rec.From, rec.To, nil)
}

// rollbackAgent switches to the release kept on the Host and hands over to
// it once the answer is sent.
func (a *Agent) rollbackAgent(ctx context.Context, op string, m *agentv1.AgentRollback) *agentv1.AgentEnvelope {
	if rec := a.releases.Record(); op != "" && rec != nil && rec.OperationID == op && rec.Kind == selfupdate.KindRollback {
		return a.recordEvent(rec)
	}
	bin, err := a.releases.Requested(ctx, op, m.Version)
	if err != nil {
		a.Log.Warn("Agent rollback refused", "version", m.Version, "err", err)
		return upgradeEvent(agentv1.AgentUpgradeEvent_REJECTED, a.Version, m.Version, err)
	}
	rec := a.releases.Record()
	a.Log.Warn("going back to the Agent release kept on this Host, on request", "from", a.Version, "to", rec.To)
	a.handover.Store(&HandOver{Binary: bin, Reason: "rollback to " + rec.To})
	return upgradeEvent(agentv1.AgentUpgradeEvent_RESTARTING, a.Version, rec.To, nil)
}

// startProbation watches a release on probation: the engine must serve
// within probationCheckWindow, and the control plane must confirm the
// release before probation ends. Otherwise the Agent switches back.
func (a *Agent) startProbation(ctx context.Context) {
	_, probation, until := a.releases.Status()
	if probation == "" {
		a.probationChecked.Store(true)
		return
	}
	a.Log.Info("this Agent release is on probation", "version", probation, "until", until)
	go func() {
		deadline := time.Now().Add(probationCheckWindow)
		for {
			err := a.driver.Check(ctx)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				a.failProbation("the engine check failed: " + err.Error())
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
		a.probationChecked.Store(true)
		a.reportUpgrade()
		t := time.NewTimer(time.Until(until))
		defer t.Stop()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, p, _ := a.releases.Status(); p == "" {
			return // confirmed
		}
		a.failProbation(fmt.Sprintf("the control plane did not confirm Agent %s by %s", probation, until.UTC().Format(time.RFC3339)))
	}()
}

// failProbation switches back to the previous release and stops the Agent
// to hand over to it.
func (a *Agent) failProbation(reason string) {
	bin, err := a.releases.RollBack("probation_failed", reason)
	if err != nil {
		a.Log.Error("probation failed, but the Agent cannot switch back", "reason", reason, "err", err)
		return
	}
	a.handover.Store(&HandOver{Binary: bin, Reason: reason})
	a.doneOnce.Do(func() { close(a.done) })
}

// reportUpgrade tells the control plane, once connected, what came of an
// upgrade it no longer hears about from the release that ran it: that the
// release on probation runs and passed its own checks, or that the Agent
// switched back.
func (a *Agent) reportUpgrade() {
	if rec := a.releases.Unreported(); rec != nil {
		ev := a.recordEvent(rec)
		ev.OperationId = rec.OperationID
		if err := a.send(ev); err != nil {
			return
		}
		a.releases.MarkReported(rec.OperationID)
		a.audit.Add("agent.rollback", "host", a.enr.HostID, "succeeded", rec.ErrorDetail,
			map[string]any{"operation_id": rec.OperationID, "from_version": rec.Left(), "to_version": rec.Running(), "error_code": rec.ErrorCode})
		return
	}
	if !a.probationChecked.Load() {
		return
	}
	rec := a.releases.Record()
	if rec == nil || rec.Stage != selfupdate.StageProbation || rec.To != a.Version {
		return
	}
	ev := a.recordEvent(rec)
	ev.OperationId = rec.OperationID
	if err := a.send(ev); err != nil {
		a.Log.Debug("probation event not sent; the heartbeat reports it too", "err", err)
	}
}

// agentRelease is what the heartbeat says of the Agent's own releases.
func (a *Agent) agentRelease() *agentv1.AgentRelease {
	prev, probation, until := a.releases.Status()
	r := &agentv1.AgentRelease{PreviousVersion: prev, ProbationVersion: probation}
	if probation != "" {
		r.ProbationUntil = timestamppb.New(until)
	}
	return r
}
