// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"testing"
	"time"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
)

// Fail-closed refuses new connections after the tenant's limit without the
// control plane and admits them again at the next contact (design 12.4).
func TestOfflineFailClosed(t *testing.T) {
	s, e := newService(t)
	ctx := context.Background()
	s.SetUsers([]*agentv1.ManagedInbound{{InboundTag: "in-1", Users: []*agentv1.ManagedUser{{Name: "dev"}}}})
	s.Contact(ctx)

	// Fail-open by default, however long the control plane is away.
	s.mu.Lock()
	s.st.LastContact = time.Now().Add(-100 * time.Hour)
	s.mu.Unlock()
	s.enforce(ctx)
	if _, b := s.blocked["dev"]; b {
		t.Fatal("blocked while fail-open")
	}

	s.SetPolicy(&agentv1.PolicySnapshot{OfflineFailClosedHours: 24})
	s.mu.Lock()
	s.st.LastContact = time.Now().Add(-23 * time.Hour)
	s.mu.Unlock()
	s.enforce(ctx)
	if _, b := s.blocked["dev"]; b {
		t.Fatal("blocked before the limit")
	}

	s.mu.Lock()
	s.st.LastContact = time.Now().Add(-25 * time.Hour)
	s.mu.Unlock()
	s.enforce(ctx)
	if s.blocked["dev"] != offlineReason || !s.st.FailClosed || e.resyncs == 0 {
		t.Fatalf("not fail-closed: %v %v", s.blocked, s.st.FailClosed)
	}
	if got := s.Effective(ingress, map[string]string{"dev": "k"}); len(got) != 0 {
		t.Fatalf("still admitted: %v", got)
	}

	s.Contact(ctx)
	if _, b := s.blocked["dev"]; b || s.st.FailClosed {
		t.Fatalf("not reopened on contact: %v", s.blocked)
	}
	var actions []string
	for _, ev := range s.Audit.Pending(10) {
		actions = append(actions, ev.Action)
	}
	if len(actions) != 2 || actions[0] != "host.offline.fail_closed" || actions[1] != "host.offline.reopened" {
		t.Fatalf("local audit: %v", actions)
	}
}
