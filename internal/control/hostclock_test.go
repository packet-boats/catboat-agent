// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"errors"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/clockskew"
	"github.com/packet-boats/catboat-agent/internal/state"
)

func TestClockAck(t *testing.T) {
	a := &Agent{StateDir: t.TempDir(), Log: slog.New(slog.DiscardHandler)}
	file := filepath.Join(a.StateDir, clockskew.File)

	// A control plane before clock_offset sends only received_at.
	sent := a.skew.Sent()
	a.clockAck(&agentv1.HeartbeatAck{ReceivedAt: timestamppb.Now()})
	if _, _, _, ok := a.skew.Offset(); ok {
		t.Fatal("measured from an ack without the control plane's times")
	}

	// The control plane's clock is 25 seconds behind this one.
	cp := sent.Add(-25 * time.Second).Add(10 * time.Millisecond)
	a.clockAck(&agentv1.HeartbeatAck{HeartbeatSentAt: timestamppb.New(sent), ReceivedAt: timestamppb.New(cp), SentAt: timestamppb.New(cp)})
	off, _, _, ok := a.skew.Offset()
	if !ok || off < 24*time.Second || off > 26*time.Second {
		t.Fatalf("offset %v, %v", off, ok)
	}
	var rec clockskew.Record
	if err := state.ReadJSON(file, &rec); err != nil || rec.OffsetMS == nil || *rec.OffsetMS < 24000 {
		t.Fatalf("kept %+v, %v", rec, err)
	}

	a.clockTLSError(errors.New("x509: certificate has expired or is not yet valid: current time 2026-11-13T09:00:00Z is before 2026-11-13T09:01:00Z"))
	rec = clockskew.Record{}
	if err := state.ReadJSON(file, &rec); err != nil || rec.TLSTimeError == "" || rec.OffsetMS == nil {
		t.Fatalf("kept %+v, %v", rec, err)
	}
	if !clockskew.IsTimeError(errors.New("rpc error: code = Unavailable desc = connection error: desc = \"transport: authentication handshake failed: tls: failed to verify certificate: x509: certificate has expired or is not yet valid\"")) {
		t.Error("gRPC's handshake error not recognized")
	}
}

func TestHostLimits(t *testing.T) {
	s := &agentv1.HostSystem{}
	hostLimits(s)
	if s.Virtualization == "" {
		t.Error("no virtualization")
	}
	t.Logf("%s, ntp %v, cpu %v, memory %v", s.Virtualization, s.NtpSynchronized, s.CgroupCpuLimitCores, s.CgroupMemoryLimitBytes)
}
