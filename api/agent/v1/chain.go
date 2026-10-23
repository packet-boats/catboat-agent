// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package agentv1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// ChainGenesis is the prev_hash of an Agent's first audit event.
const ChainGenesis = "0000000000000000000000000000000000000000000000000000000000000000"

type chainEvent struct {
	AgentSeq     uint64 `json:"agent_seq"`
	OccurredAt   string `json:"occurred_at"`
	Action       string `json:"action"`
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	Outcome      string `json:"outcome"`
	Reason       string `json:"reason"`
	PayloadJSON  string `json:"payload_json"`
}

// ChainHash is the hash an Agent audit event carries: the hex SHA-256 of its
// canonical JSON (every field but prev_hash and hash, in the order above,
// occurred_at in RFC 3339 UTC with nanoseconds) followed by prev_hash. The
// Agent sets it and the control plane checks it.
func ChainHash(e *AgentAuditEvent) string {
	c := chainEvent{AgentSeq: e.GetAgentSeq(), OccurredAt: e.GetOccurredAt().AsTime().UTC().Format(time.RFC3339Nano),
		Action: e.GetAction(), ResourceType: e.GetResourceType(), ResourceID: e.GetResourceId(), Outcome: e.GetOutcome(),
		Reason: e.GetReason(), PayloadJSON: e.GetPayloadJson()}
	b, _ := json.Marshal(c)
	h := sha256.New()
	h.Write(b)
	h.Write([]byte(e.GetPrevHash()))
	return hex.EncodeToString(h.Sum(nil))
}
