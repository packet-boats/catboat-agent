// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"time"

	"github.com/packet-boats/catboat-agent/internal/clock"
)

// Offline rules (design 12.4). By default an ingress keeps admitting new
// connections however long the control plane is away (fail-open). A tenant
// may choose fail-closed after N hours: the Agent then removes its devices
// from the engine, so new connections are refused, and keeps the existing
// ones. It opens again at the next contact. Hours count on the business
// clock from the last heartbeat the control plane acknowledged.

// offlineReason is the block reason of fail-closed; its connections stay.
const offlineReason = "offline_fail_closed"

// contactSaveEvery bounds how often the last contact is written to disk.
const contactSaveEvery = time.Minute

// Contact records that the control plane took a heartbeat.
func (s *Service) Contact(ctx context.Context) {
	s.mu.Lock()
	now := clock.Now()
	save := now.Sub(s.st.LastContact) >= contactSaveEvery || s.st.FailClosed
	s.st.LastContact = now
	if save {
		s.save()
	}
	reopen := s.st.FailClosed
	s.mu.Unlock()
	if reopen {
		s.enforce(ctx)
	}
}

// offline reports whether fail-closed applies at now. The caller holds s.mu.
func (s *Service) offline(now time.Time) bool {
	h := s.st.Policy.FailClosedHours
	if h == 0 || s.st.LastContact.IsZero() {
		return false
	}
	return now.Sub(s.st.LastContact) >= time.Duration(h)*time.Hour
}

// offlineChanged writes the local audit event when fail-closed starts or
// ends. The caller holds s.mu.
func (s *Service) offlineChanged(now time.Time, closed bool) {
	if closed == s.st.FailClosed {
		return
	}
	s.st.FailClosed = closed
	p := map[string]any{"fail_closed_hours": s.st.Policy.FailClosedHours,
		"last_contact": s.st.LastContact.UTC().Format(time.RFC3339)}
	if closed {
		s.Log.Warn("control plane out of reach past the tenant's limit; refusing new connections, keeping existing ones",
			"last_contact", s.st.LastContact, "hours", s.st.Policy.FailClosedHours)
		s.Audit.Add("host.offline.fail_closed", "host", "", "succeeded", "control plane unreachable", p)
	} else {
		s.Log.Info("new connections admitted again", "last_contact", s.st.LastContact)
		s.Audit.Add("host.offline.reopened", "host", "", "succeeded", "", p)
	}
}
