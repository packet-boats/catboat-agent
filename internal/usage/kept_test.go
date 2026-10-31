// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"testing"
	"time"

	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
)

// A control plane restored from a backup gets the acknowledged usage again:
// each source's day boundaries and latest snapshot from the last 7 days.
func TestKeptSnapshotsAfterRestore(t *testing.T) {
	s, _ := newService(t)
	now := time.Now()
	read := func(n int64, at time.Time, boundary bool) {
		s.mu.Lock()
		s.recordIngress(ingress, singbox.SSMUser{Username: "dev", UplinkBytes: n, DownlinkBytes: n}, 1000, 1, at, boundary)
		s.mu.Unlock()
	}
	ack := func() {
		for b := s.nextBatch(); b != nil; b = s.nextBatch() {
			s.acked(b.BatchId)
		}
	}
	read(10, now.Add(-9*24*time.Hour), true) // a boundary too old to keep
	read(20, now.Add(-2*24*time.Hour), true) // a day boundary
	read(30, now.Add(-time.Hour), false)
	read(40, now.Add(-time.Minute), false) // the latest
	ack()
	if len(s.st.Queue) != 0 {
		t.Fatalf("acknowledged snapshots still queued: %d", len(s.st.Queue))
	}
	ups := func(qs []snapshot) []int64 {
		var out []int64
		for _, q := range qs {
			out = append(out, q.Up)
		}
		return out
	}
	if got := ups(s.kept); len(got) != 2 || got[0] != 20 || got[1] != 40 {
		t.Fatalf("kept %v, want the boundary 20 and the latest 40", got)
	}

	// Kept across a restart: the first save is not held back.
	s2 := &Service{StateDir: s.StateDir, Log: s.Log, Audit: s.Audit}
	if err := s2.Open(&fakeEngine{}); err != nil {
		t.Fatal(err)
	}
	if got := ups(s2.kept); len(got) != 2 {
		t.Fatalf("kept after a restart %v", got)
	}

	// A new snapshot waits in the queue; the kept ones go before it, once.
	read(50, now, false)
	if n := s.Requeue(); n != 2 {
		t.Fatalf("requeued %d, want 2", n)
	}
	if got := ups(s.st.Queue); len(got) != 3 || got[0] != 20 || got[1] != 40 || got[2] != 50 {
		t.Fatalf("queue %v, want 20 40 50", got)
	}
	if n := s.Requeue(); n != 0 {
		t.Fatalf("requeued %d already queued snapshots", n)
	}
	ack()
	if got := ups(s.kept); len(got) != 2 || got[0] != 20 || got[1] != 50 {
		t.Fatalf("kept after the resend %v, want 20 50", got)
	}
}
