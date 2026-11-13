// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package clockskew measures how far the Host's clock is from the control
// plane's, as NTP does, from each heartbeat and its ack: when the Agent
// sent the heartbeat (t1), when the control plane received it (t2) and
// sent the ack (t3), and when the ack arrived (t4). The offset is
// ((t1-t2)+(t4-t3))/2, the Agent's clock minus the control plane's; it is
// off by at most half the round trip, when the two directions take
// different times. Catboat never sets the clock: an SS2022 peer refuses
// messages more than 30 seconds off, so the control plane warns instead.
package clockskew

import (
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"time"
)

// keep bounds the heartbeats waiting for their ack.
const keep = 8

type Meter struct {
	// Now is the Host's clock; nil is time.Now. Times it returns keep
	// their monotonic reading, so the round trip is measured on it even
	// if the wall clock is set meanwhile.
	Now func() time.Time

	mu     sync.Mutex
	sent   []time.Time
	offset time.Duration
	rtt    time.Duration
	at     time.Time
	ok     bool
}

func (m *Meter) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Sent records a heartbeat sent now and returns its sent_at.
func (m *Meter) Sent() time.Time {
	t := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, t)
	if len(m.sent) > keep {
		m.sent = m.sent[len(m.sent)-keep:]
	}
	return t
}

// Ack takes an ack's echoed sent_at and the control plane's times. It
// reports whether it measured: an ack for an unknown heartbeat, or with
// times out of order, is dropped.
func (m *Meter) Ack(echo, received, sent time.Time) bool {
	t4 := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	i := -1
	for j, t := range m.sent {
		if t.Equal(echo) {
			i = j
		}
	}
	if i < 0 || sent.Before(received) {
		return false
	}
	t1 := m.sent[i]
	m.sent = append(m.sent[:i:i], m.sent[i+1:]...)
	// t4 by elapsed time since t1, on the monotonic clock where there is
	// one.
	t4 = t1.Add(t4.Sub(t1))
	rtt := t4.Sub(t1) - sent.Sub(received)
	if rtt < 0 {
		rtt = 0
	}
	m.offset = (t1.Sub(received) + t4.Sub(sent)) / 2
	m.rtt, m.at, m.ok = rtt, t4, true
	return true
}

// Offset is the last measurement: the Agent's clock minus the control
// plane's, the round trip it was measured over, and when.
func (m *Meter) Offset() (offset, rtt time.Duration, at time.Time, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.offset, m.rtt, m.at, m.ok
}

// File is where the Agent keeps its last measurement in its state
// directory, for catboat-agent diagnose.
const File = "clock.json"

// Record is the content of File.
type Record struct {
	OffsetMS   *int64     `json:"offset_ms,omitempty"`
	RTTMS      int64      `json:"rtt_ms,omitempty"`
	MeasuredAt *time.Time `json:"measured_at,omitempty"`
	// TLSTimeError is the last connection to the control plane that failed
	// on a certificate's validity times, which a wrong clock causes: then
	// no heartbeat gets through and nothing is measured.
	TLSTimeError   string     `json:"tls_time_error,omitempty"`
	TLSTimeErrorAt *time.Time `json:"tls_time_error_at,omitempty"`
}

// IsTimeError reports whether a connection failed on a certificate's
// validity times.
func IsTimeError(err error) bool {
	var ci x509.CertificateInvalidError
	if errors.As(err, &ci) && ci.Reason == x509.Expired {
		return true
	}
	// gRPC reports a handshake failure as text.
	return err != nil && strings.Contains(err.Error(), "certificate has expired or is not yet valid")
}
