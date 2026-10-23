// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
)

func TestUnsupportedNamesTheField(t *testing.T) {
	known := &agentv1.ControllerEnvelope{Body: &agentv1.ControllerEnvelope_EngineSwitch{EngineSwitch: &agentv1.EngineSwitch{}}}
	if got := unsupported(known).GetUnsupported().GetFieldNumber(); got != 17 {
		t.Errorf("a defined message the Agent does not handle: field %d, want 17", got)
	}

	// A body from a newer protocol arrives as an unknown field.
	b, err := proto.Marshal(&agentv1.ControllerEnvelope{OperationId: "op"})
	if err != nil {
		t.Fatal(err)
	}
	b = protowire.AppendTag(b, 99, protowire.BytesType)
	b = protowire.AppendBytes(b, nil)
	var newer agentv1.ControllerEnvelope
	if err := proto.Unmarshal(b, &newer); err != nil {
		t.Fatal(err)
	}
	if got := unsupported(&newer).GetUnsupported().GetFieldNumber(); got != 99 {
		t.Errorf("a message from a newer protocol: field %d, want 99", got)
	}
}
