// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package auditlog keeps the actions the Agent takes on its own, such as
// blocking a device whose budget slice expired while offline, and reports
// them to the control plane once it can reach it again. Every
// event has a sequence number, so a resend is stored once, and the queue is
// a hash chain: each event names the hash of the one before, so the
// control plane notices an event changed or removed on the Host.
package auditlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/clock"
	"github.com/packet-boats/catboat-agent/internal/state"
)

// maxQueued bounds the queue while offline; the oldest events go first.
const maxQueued = 10000

type Event struct {
	Seq          uint64         `json:"seq"`
	At           time.Time      `json:"at"`
	Action       string         `json:"action"`
	ResourceType string         `json:"resource_type"`
	ResourceID   string         `json:"resource_id"`
	Outcome      string         `json:"outcome"`
	Reason       string         `json:"reason,omitempty"`
	Payload      map[string]any `json:"payload,omitempty"`
	// PayloadJSON is the payload as hashed and sent. Events queued before
	// the chain existed have neither it nor a hash.
	PayloadJSON string `json:"payload_json,omitempty"`
	PrevHash    string `json:"prev_hash,omitempty"`
	Hash        string `json:"hash,omitempty"`
}

type file struct {
	NextSeq uint64  `json:"next_seq"`
	Queue   []Event `json:"queue"`
	Dropped uint64  `json:"dropped,omitempty"`
	Head    string  `json:"head,omitempty"` // hash of the last event added
}

func (e *Event) proto() *agentv1.AgentAuditEvent {
	p := e.PayloadJSON
	if e.Hash == "" {
		b, _ := json.Marshal(e.Payload)
		p = string(b)
	}
	return &agentv1.AgentAuditEvent{AgentSeq: e.Seq, OccurredAt: timestamppb.New(e.At), Action: e.Action,
		ResourceType: e.ResourceType, ResourceId: e.ResourceID, Outcome: e.Outcome, Reason: e.Reason, PayloadJson: p,
		PrevHash: e.PrevHash, Hash: e.Hash}
}

type Log struct {
	Dir string
	Log *slog.Logger

	mu    sync.Mutex
	f     *file
	added chan struct{}
	// closed stops writing the queue, once the Host is removed and its
	// state is about to be deleted.
	closed bool
}

// Close stops writing the queue to disk.
func (l *Log) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
}

func (l *Log) save() {
	if l.closed {
		return
	}
	if err := state.WriteJSON(l.path(), l.f, 0o600); err != nil {
		l.Log.Error("could not save the audit queue", "err", err)
	}
}

func (l *Log) path() string { return filepath.Join(l.Dir, "audit-queue.json") }

func (l *Log) load() {
	if l.f != nil {
		return
	}
	l.f = &file{NextSeq: 1}
	if err := state.ReadJSON(l.path(), l.f); err != nil && !errors.Is(err, os.ErrNotExist) {
		l.Log.Error("audit queue unreadable; starting a new one", "err", err)
	}
	if l.f.NextSeq == 0 {
		l.f.NextSeq = 1
	}
	l.added = make(chan struct{}, 1)
}

// Add records an event and returns its sequence number.
func (l *Log) Add(action, resourceType, resourceID, outcome, reason string, payload map[string]any) uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	pj, _ := json.Marshal(payload)
	prev := l.f.Head
	if prev == "" {
		prev = agentv1.ChainGenesis
	}
	ev := Event{Seq: l.f.NextSeq, At: clock.Now().UTC(), Action: action, ResourceType: resourceType,
		ResourceID: resourceID, Outcome: outcome, Reason: reason, Payload: payload, PayloadJSON: string(pj), PrevHash: prev}
	ev.Hash = agentv1.ChainHash(ev.proto())
	l.f.Head = ev.Hash
	l.f.NextSeq++
	l.f.Queue = append(l.f.Queue, ev)
	if len(l.f.Queue) > maxQueued {
		l.f.Dropped += uint64(len(l.f.Queue) - maxQueued)
		l.f.Queue = l.f.Queue[len(l.f.Queue)-maxQueued:]
	}
	l.save()
	l.Log.Info("local audit event", "action", action, "resource", resourceID, "reason", reason)
	select {
	case l.added <- struct{}{}:
	default:
	}
	return ev.Seq
}

// Pending returns up to max events not yet acknowledged, oldest first.
func (l *Log) Pending(max int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	n := min(len(l.f.Queue), max)
	return append([]Event(nil), l.f.Queue[:n]...)
}

func (l *Log) ack(through uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := 0
	for i < len(l.f.Queue) && l.f.Queue[i].Seq <= through {
		i++
	}
	if i == 0 {
		return
	}
	l.f.Queue = l.f.Queue[i:]
	l.save()
}

// Report sends queued events on the ReportAudit stream until ctx ends or the
// stream fails.
func (l *Log) Report(ctx context.Context, client agentv1.AgentControlClient) error {
	l.mu.Lock()
	l.load()
	added := l.added
	l.mu.Unlock()
	st, err := client.ReportAudit(ctx)
	if err != nil {
		return err
	}
	for {
		batch := l.Pending(200)
		if len(batch) == 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-added:
				continue
			case <-time.After(30 * time.Second):
				continue
			}
		}
		msg := &agentv1.AgentAuditBatch{}
		for i := range batch {
			msg.Events = append(msg.Events, batch[i].proto())
		}
		if err := st.Send(msg); err != nil {
			return err
		}
		ack, err := st.Recv()
		if err != nil {
			return err
		}
		l.ack(ack.AckedThroughSequence)
	}
}

// InboxEvent is an event another process left for the Agent, such as
// catboat-agent diagnose: only the running Agent writes the queue.
type InboxEvent struct {
	Action       string         `json:"action"`
	ResourceType string         `json:"resource_type"`
	ResourceID   string         `json:"resource_id"`
	Outcome      string         `json:"outcome"`
	At           time.Time      `json:"at"`
	Payload      map[string]any `json:"payload"`
}

// InboxDir is where other processes leave events, in the state directory.
func InboxDir(stateDir string) string { return filepath.Join(stateDir, "audit-inbox") }

// Leave puts an event in the inbox.
func Leave(stateDir string, ev InboxEvent) error {
	dir := InboxDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return state.WriteJSON(filepath.Join(dir, fmt.Sprintf("%020d.json", ev.At.UnixNano())), ev, 0o600)
}

// ImportInbox adds the events left in the inbox to the queue, oldest
// first, with when they happened in the payload as at, and removes them.
func (l *Log) ImportInbox() {
	files, _ := filepath.Glob(filepath.Join(InboxDir(l.Dir), "*.json"))
	sort.Strings(files)
	for _, f := range files {
		var ev InboxEvent
		if err := state.ReadJSON(f, &ev); err != nil {
			l.Log.Warn("ignoring an unreadable event left for the audit queue", "file", f, "err", err)
			os.Remove(f)
			continue
		}
		if ev.Payload == nil {
			ev.Payload = map[string]any{}
		}
		ev.Payload["at"] = ev.At.UTC().Format(time.RFC3339Nano)
		l.Add(ev.Action, ev.ResourceType, ev.ResourceID, ev.Outcome, "", ev.Payload)
		if err := os.Remove(f); err != nil {
			l.Log.Warn("could not remove an event added to the audit queue", "file", f, "err", err)
		}
	}
}
