// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
)

const batchSize = 500

// Report sends queued snapshots on the ReportUsage stream until ctx ends or
// the stream fails. A batch leaves the queue only when the control plane
// acknowledges it, so a lost ack means a resend, never a lost snapshot.
func (s *Service) Report(ctx context.Context, client agentv1.AgentControlClient) error {
	st, err := client.ReportUsage(ctx)
	if err != nil {
		return err
	}
	defer s.unflight()
	acks := make(chan *agentv1.UsageAck, 4)
	errc := make(chan error, 1)
	go func() {
		for {
			a, err := st.Recv()
			if err != nil {
				errc <- err
				return
			}
			acks <- a
		}
	}()
	wait := func(id uint64) error {
		timeout := time.NewTimer(30 * time.Second)
		defer timeout.Stop()
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case err := <-errc:
				return err
			case <-timeout.C:
				return errors.New("no acknowledgement for a usage batch")
			case a := <-acks:
				if a.BatchId == id {
					return nil
				}
			}
		}
	}
	drained := false
	var drainedAt time.Time
	var last *agentv1.UsageSnapshotBatch
	for {
		b := s.nextBatch()
		if b == nil {
			s.flushKept()
			// Repeat the marker now and then: the control plane keeps it per
			// connection and may have missed it.
			if !drained || time.Since(drainedAt) > 30*time.Second {
				// Tell the control plane the backlog is in, so it can settle
				// offline usage before it hands out new slices.
				if err := st.Send(&agentv1.UsageSnapshotBatch{}); err != nil {
					return err
				}
				if err := wait(0); err != nil {
					return err
				}
				drained, drainedAt = true, time.Now()
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case err := <-errc:
				return err
			case <-s.queued:
			case <-time.After(5 * time.Second):
			}
			continue
		}
		drained = false
		if s.Chaos {
			// Lab only: reorder, repeat, and replay an older batch.
			rand.Shuffle(len(b.Snapshots), func(i, j int) { b.Snapshots[i], b.Snapshots[j] = b.Snapshots[j], b.Snapshots[i] })
			if err := st.Send(b); err != nil {
				return err
			}
			if last != nil && rand.IntN(2) == 0 {
				old := &agentv1.UsageSnapshotBatch{BatchId: b.BatchId + 1<<40, Snapshots: last.Snapshots}
				if err := st.Send(old); err != nil {
					return err
				}
			}
			last = b
		}
		if err := st.Send(b); err != nil {
			return err
		}
		if err := wait(b.BatchId); err != nil {
			return err
		}
		s.acked(b.BatchId)
	}
}

func (s *Service) nextBatch() *agentv1.UsageSnapshotBatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := s.unsent(batchSize)
	if len(idx) == 0 {
		return nil
	}
	s.st.NextBatch++
	id := s.st.NextBatch
	b := &agentv1.UsageSnapshotBatch{BatchId: id}
	for _, i := range idx {
		q := &s.st.Queue[i]
		q.Batch = id
		b.Snapshots = append(b.Snapshots, &agentv1.UsageSnapshot{
			MeterId: q.MeterID, MeterClass: q.Class, CredentialId: q.Credential, RouteInstanceId: q.Route,
			Interface: q.Interface, Source: &agentv1.UsageSource{Kind: q.Kind, InstanceId: q.Instance,
				StartedAt: timestamppb.New(time.UnixMilli(q.StartedAt))},
			Sequence: q.Seq, IntervalEnd: timestamppb.New(q.At), UplinkBytesTotal: q.Up, DownlinkBytesTotal: q.Down,
			ChargedUplinkBytesTotal: q.CUp, ChargedDownlinkBytesTotal: q.CDown, ChargePolicyRev: q.PolicyRev,
			ConfigRevision: q.Revision, Boundary: q.Boundary,
		})
	}
	n := 0
	for _, q := range s.st.Queue {
		if q.Batch == 0 {
			n++
		}
	}
	b.QueuedAfter = uint64(n)
	return b
}

func (s *Service) acked(id uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.st.Queue[:0]
	var done []snapshot
	for _, q := range s.st.Queue {
		if q.Batch != id {
			out = append(out, q)
		} else {
			done = append(done, q)
		}
	}
	s.st.Queue = out
	s.save()
	s.keep(done)
}

// unflight returns unacknowledged snapshots to the queue after the stream
// ends.
func (s *Service) unflight() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Queue {
		s.st.Queue[i].Batch = 0
	}
}
