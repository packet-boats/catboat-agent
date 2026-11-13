// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"path/filepath"
	"time"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/clockskew"
	"github.com/packet-boats/catboat-agent/internal/state"
	"github.com/packet-boats/catboat-agent/internal/virt"
)

// hostLimits adds what the Host runs in, its clock's sync state and the
// cgroup limits the Agent sees to a heartbeat's HostSystem.
func hostLimits(s *agentv1.HostSystem) {
	s.Virtualization = virt.Detect()
	if synced, ok := clockskew.Synchronized(); ok {
		s.NtpSynchronized = &synced
	}
	cores, coresOK, mem, memOK := virt.Probe{}.Limits()
	if coresOK {
		s.CgroupCpuLimitCores = &cores
	}
	if memOK {
		s.CgroupMemoryLimitBytes = &mem
	}
}

// clockSaveEvery is how often an unchanged measurement is written again.
const clockSaveEvery = 10 * time.Minute

// clockAck measures the clock from an ack that carries the control plane's
// times, and keeps the result for catboat-agent diagnose when it changed
// by a second or more, or every ten minutes.
func (a *Agent) clockAck(ack *agentv1.HeartbeatAck) {
	if ack.GetHeartbeatSentAt() == nil || ack.GetReceivedAt() == nil || ack.GetSentAt() == nil {
		return // a control plane before clock_offset
	}
	if !a.skew.Ack(ack.HeartbeatSentAt.AsTime(), ack.ReceivedAt.AsTime(), ack.SentAt.AsTime()) {
		return
	}
	off, rtt, at, _ := a.skew.Offset()
	ms := off.Milliseconds()
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	prev := a.clockSaved.OffsetMS
	if prev != nil && abs(*prev-ms) < 1000 && time.Since(a.clockSavedAt) < clockSaveEvery {
		return
	}
	if abs(ms) >= 5000 && (prev == nil || abs(*prev) < 5000) {
		a.Log.Warn("this Host's clock is off from the control plane's; enable chrony or systemd-timesyncd",
			"offset", off.Round(time.Millisecond), "round_trip", rtt.Round(time.Millisecond))
	}
	at = at.UTC()
	a.clockSaved.OffsetMS, a.clockSaved.RTTMS, a.clockSaved.MeasuredAt = &ms, rtt.Milliseconds(), &at
	a.saveClock()
}

// clockTLSError notes a connection that failed on certificate times: with
// the clock that far off, no heartbeat gets through to measure it.
func (a *Agent) clockTLSError(err error) {
	a.Log.Warn("the connection to the control plane failed on certificate validity times; this Host's clock may be wrong: enable chrony or systemd-timesyncd",
		"host_time", time.Now().UTC().Format(time.RFC3339))
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	now := time.Now().UTC()
	a.clockSaved.TLSTimeError, a.clockSaved.TLSTimeErrorAt = err.Error(), &now
	a.saveClock()
}

func (a *Agent) saveClock() {
	if err := state.WriteJSON(filepath.Join(a.StateDir, clockskew.File), a.clockSaved, 0o600); err != nil {
		a.Log.Warn("could not keep the clock measurement", "err", err)
		return
	}
	a.clockSavedAt = time.Now()
}

func abs(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}
