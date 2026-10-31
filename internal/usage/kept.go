// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/packet-boats/catboat-agent/internal/clock"
	"github.com/packet-boats/catboat-agent/internal/state"
)

// KeepAcked is how long snapshots the control plane acknowledged are kept.
// A control plane restored from a backup has lost what it took after the
// backup; when it raises the generation, the Agent reports the kept
// snapshots again and the control plane counts the bytes it does not have.
// Snapshots are cumulative, so the last of each source and the day
// boundaries are enough.
const KeepAcked = 7 * 24 * time.Hour

// keptSaveEvery limits how often usage-kept.json is written. A crash loses
// at most this much of it, and later snapshots of a source carry the bytes
// of the lost ones.
const keptSaveEvery = time.Minute

type keptFile struct {
	Snapshots []snapshot `json:"snapshots"`
}

func (s *Service) keptPath() string { return filepath.Join(s.StateDir, "usage-kept.json") }

func (s *Service) openKept() error {
	var f keptFile
	if err := state.ReadJSON(s.keptPath(), &f); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.kept = f.Snapshots
	return nil
}

// keep adds acknowledged snapshots and drops what is no longer needed; the
// caller holds s.mu.
func (s *Service) keep(acked []snapshot) {
	if len(acked) == 0 {
		return
	}
	for _, q := range acked {
		q.Batch = 0
		s.kept = append(s.kept, q)
	}
	s.kept = compactKept(s.kept, clock.Now())
	s.keptDirty = true
	if time.Since(s.keptSaved) >= keptSaveEvery {
		s.saveKept()
	}
}

// flushKept writes usage-kept.json if a write was held back.
func (s *Service) flushKept() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.keptSaved) >= keptSaveEvery {
		s.saveKept()
	}
}

func (s *Service) saveKept() {
	if s.frozen || !s.keptDirty {
		return
	}
	if err := state.WriteJSON(s.keptPath(), keptFile{Snapshots: s.kept}, 0o600); err != nil {
		s.Log.Error("could not save the kept usage snapshots", "err", err)
		return
	}
	s.keptDirty, s.keptSaved = false, time.Now()
}

// compactKept keeps, for each source, its day boundaries and its latest
// snapshot, all from the last KeepAcked.
func compactKept(kept []snapshot, now time.Time) []snapshot {
	type key struct {
		meter, instance string
		seq             uint64
	}
	latest := map[[2]string]uint64{}
	for _, q := range kept {
		k := [2]string{q.MeterID, q.Instance}
		latest[k] = max(latest[k], q.Seq)
	}
	seen := map[key]bool{}
	out := kept[:0]
	for _, q := range kept {
		k := key{q.MeterID, q.Instance, q.Seq}
		if seen[k] || now.Sub(q.At) > KeepAcked {
			continue
		}
		if q.Boundary || latest[[2]string{q.MeterID, q.Instance}] == q.Seq {
			seen[k] = true
			out = append(out, q)
		}
	}
	return out
}

// Requeue reports the kept snapshots again. The Agent calls it when a
// control plane raises the generation, which a restore from a backup does.
// The control plane counts each snapshot once, so those it has cost
// nothing.
func (s *Service) Requeue() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st == nil || len(s.kept) == 0 {
		return 0
	}
	type key struct {
		meter, instance string
		seq             uint64
	}
	queued := map[key]bool{}
	for _, q := range s.st.Queue {
		queued[key{q.MeterID, q.Instance, q.Seq}] = true
	}
	s.kept = compactKept(s.kept, clock.Now())
	var add []snapshot
	for _, q := range s.kept {
		if !queued[key{q.MeterID, q.Instance, q.Seq}] {
			add = append(add, q)
		}
	}
	sort.SliceStable(add, func(i, j int) bool { return add[i].At.Before(add[j].At) })
	// Before the queue: older than anything waiting there.
	s.st.Queue = append(add, s.st.Queue...)
	s.save()
	s.notifyQueued()
	return len(add)
}
