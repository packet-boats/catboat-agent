// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package auditlog

import (
	"io"
	"log/slog"
	"testing"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
)

// Each event names the hash of the one before, the chain survives a restart,
// and changing an event breaks its hash.
func TestChain(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	l := &Log{Dir: dir, Log: log}
	l.Add("a", "host", "", "succeeded", "", map[string]any{"n": 1})
	l.Add("b", "credential", "c1", "succeeded", "why", nil)
	l2 := &Log{Dir: dir, Log: log} // a restarted Agent
	l2.Add("c", "host", "", "failed", "", map[string]any{"x": "y"})

	evs := l2.Pending(10)
	if len(evs) != 3 {
		t.Fatalf("%d events", len(evs))
	}
	prev := agentv1.ChainGenesis
	for _, e := range evs {
		p := e.proto()
		if p.PrevHash != prev || agentv1.ChainHash(p) != p.Hash {
			t.Fatalf("event %d: prev %s hash %s", e.Seq, p.PrevHash, p.Hash)
		}
		prev = p.Hash
	}
	p := evs[1].proto()
	p.Reason = "changed"
	if agentv1.ChainHash(p) == p.Hash {
		t.Fatal("a changed event keeps its hash")
	}
}
