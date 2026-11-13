// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package clockskew

import (
	"testing"
	"time"
)

// TestOffset simulates an Agent whose clock is ahead or behind and paths
// that take different times each way: the measured offset is within half
// the round trip of the real one.
func TestOffset(t *testing.T) {
	base := time.Date(2026, 11, 13, 8, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name      string
		skew      time.Duration // Agent minus control plane
		up, down  time.Duration // Agent to control plane, and back
		processed time.Duration // between the control plane's receive and send
	}{
		{"agent 25s fast", 25 * time.Second, 40 * time.Millisecond, 40 * time.Millisecond, time.Millisecond},
		{"agent 25s slow", -25 * time.Second, 40 * time.Millisecond, 40 * time.Millisecond, time.Millisecond},
		{"fast, slow uplink", 25 * time.Second, 300 * time.Millisecond, 20 * time.Millisecond, 5 * time.Millisecond},
		{"slow, slow downlink", -25 * time.Second, 15 * time.Millisecond, 450 * time.Millisecond, 0},
		{"in step", 0, 80 * time.Millisecond, 10 * time.Millisecond, 2 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			real := base // the control plane's clock, which is right
			m := &Meter{Now: func() time.Time { return real.Add(c.skew) }}
			t1 := m.Sent()
			real = real.Add(c.up)
			received := real
			real = real.Add(c.processed)
			sent := real
			real = real.Add(c.down)
			if !m.Ack(t1, received, sent) {
				t.Fatal("ack not used")
			}
			off, rtt, _, ok := m.Offset()
			if !ok {
				t.Fatal("no offset")
			}
			if want := c.up + c.down; rtt != want {
				t.Errorf("rtt %v, want %v", rtt, want)
			}
			if d := (off - c.skew).Abs(); d > rtt/2 {
				t.Errorf("offset %v, real %v: off by %v, more than half the round trip %v", off, c.skew, d, rtt)
			}
		})
	}
}

func TestAckMatching(t *testing.T) {
	now := time.Date(2026, 11, 13, 8, 0, 0, 0, time.UTC)
	m := &Meter{Now: func() time.Time { return now }}
	if _, _, _, ok := m.Offset(); ok {
		t.Fatal("offset before any ack")
	}
	first := m.Sent()
	now = now.Add(15 * time.Second)
	second := m.Sent()
	now = now.Add(50 * time.Millisecond)
	if m.Ack(second.Add(time.Nanosecond), now, now) {
		t.Fatal("an ack for no heartbeat was used")
	}
	if m.Ack(second, now, now.Add(-time.Second)) {
		t.Fatal("an ack sent before it was received was used")
	}
	// The first heartbeat's late ack still counts, once.
	if !m.Ack(first, now.Add(-time.Second), now.Add(-time.Second)) {
		t.Fatal("late ack not used")
	}
	if m.Ack(first, now, now) {
		t.Fatal("the same heartbeat was used twice")
	}
	for i := 0; i < 2*keep; i++ {
		m.Sent()
	}
	if len(m.sent) != keep {
		t.Fatalf("%d heartbeats kept, want %d", len(m.sent), keep)
	}
}

func TestSynchronized(t *testing.T) {
	synced, ok := Synchronized()
	t.Logf("synchronized %v, readable %v", synced, ok)
}
