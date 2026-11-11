// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package sources totals where each device key's connections come from:
// for every UTC hour and source address, the connections opened, the bytes
// moved and the minutes with traffic, on this Host's entries. The control
// plane uses the totals to notice a key used from two countries at once.
//
// The totals of the current and the previous hour are kept on disk and
// queued for the control plane every few minutes, within a minute of a new
// source and when the hour ends, so
// a restart loses at most the last minute and an outage loses nothing until
// the bounded queue fills. Each queued record has a sequence number and
// replaces any queued record of the same key, source and hour, so resends
// are harmless.
package sources

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/clock"
	"github.com/packet-boats/catboat-agent/internal/state"
)

const (
	// MaxPerHour bounds the sources recorded per device key and hour; more
	// are left out. A key seen from that many addresses in an hour is far
	// over max_ips_per_device already.
	MaxPerHour = 64
	// maxQueued bounds the queue while the control plane can't be reached;
	// the oldest records go first.
	maxQueued = 50000
	// maxAge drops queued records of hours longer ago than this: the
	// control plane keeps 30 days, and its rules look at the last day.
	maxAge = 7 * 24 * time.Hour
)

var (
	// unimplementedWait is how long a Host waits before asking again a
	// control plane that does not take device sources.
	unimplementedWait = time.Hour
	// queueEvery is how often changed totals are queued within an hour,
	// and newEvery how soon a new source is.
	queueEvery = 5 * time.Minute
	newEvery   = time.Minute
	// saveEvery is how often changed totals are written to disk.
	saveEvery = time.Minute
	// tickEvery is how often Run looks at the clock.
	tickEvery = 15 * time.Second
)

// Record is a device key's totals from one source in one hour.
type Record struct {
	Seq         uint64    `json:"seq,omitempty"` // queued records only
	Credential  string    `json:"credential"`
	Hour        time.Time `json:"hour"`
	Source      string    `json:"source"`
	Connections uint32    `json:"connections"`
	Bytes       int64     `json:"bytes"`
	Minutes     uint64    `json:"minutes"` // bit m: active in minute m
}

func (r *Record) key() key { return key{r.Credential, r.Hour.Unix(), r.Source} }

func (r *Record) proto() *agentv1.DeviceSourceHour {
	return &agentv1.DeviceSourceHour{Sequence: r.Seq, CredentialId: r.Credential, Hour: timestamppb.New(r.Hour),
		Source: r.Source, Connections: r.Connections, Bytes: r.Bytes, ActiveMinutes: r.Minutes}
}

type key struct {
	cred   string
	hour   int64
	source string
}

type credHour struct {
	cred string
	hour int64
}

type file struct {
	NextSeq uint64    `json:"next_seq"`
	Totals  []*Record `json:"totals"` // the current and the previous hour
	Queue   []Record  `json:"queue"`  // queued, not yet acknowledged
	Dropped uint64    `json:"dropped,omitempty"`
}

// Log holds the totals. The zero Log with Dir and Log set is ready; a nil
// *Log records nothing.
type Log struct {
	Dir string
	Log *slog.Logger

	mu       sync.Mutex
	f        *file
	totals   map[key]*Record
	perHour  map[credHour]int
	dirty    map[key]bool // changed since last queued
	fresh    bool         // a new source since last queued
	queuedAt time.Time
	changed  bool // differs from the file
	savedAt  time.Time
	capped   map[credHour]bool // logged once
	added    chan struct{}
	// closed stops writing the file, once the Host is removed and its
	// state is about to be deleted.
	closed bool
}

func (l *Log) path() string { return filepath.Join(l.Dir, "device-sources.json") }

func (l *Log) load() {
	if l.f != nil {
		return
	}
	l.f = &file{NextSeq: 1}
	if err := state.ReadJSON(l.path(), l.f); err != nil && !errors.Is(err, os.ErrNotExist) {
		l.Log.Error("device sources unreadable; starting anew", "err", err)
		l.f = &file{NextSeq: 1}
	}
	if l.f.NextSeq == 0 {
		l.f.NextSeq = 1
	}
	l.totals, l.perHour, l.dirty, l.capped = map[key]*Record{}, map[credHour]int{}, map[key]bool{}, map[credHour]bool{}
	for _, r := range l.f.Totals {
		l.totals[r.key()] = r
		l.perHour[credHour{r.Credential, r.Hour.Unix()}]++
	}
	l.added = make(chan struct{}, 1)
}

// Close stops writing to disk.
func (l *Log) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
}

// Opened counts a connection a device key opened from source at at.
func (l *Log) Opened(cred string, source netip.Addr, at time.Time) {
	l.add(cred, source, at, 1, 0)
}

// Moved counts bytes a device key's connection from source moved by at.
func (l *Log) Moved(cred string, source netip.Addr, bytes int64, at time.Time) {
	if bytes > 0 {
		l.add(cred, source, at, 0, bytes)
	}
}

func (l *Log) add(cred string, source netip.Addr, at time.Time, conns uint32, bytes int64) {
	if l == nil || cred == "" || !source.IsValid() {
		return
	}
	at = at.UTC()
	hour := at.Truncate(time.Hour)
	k := key{cred, hour.Unix(), source.Unmap().String()}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	r := l.totals[k]
	if r == nil {
		ch := credHour{cred, k.hour}
		if l.perHour[ch] >= MaxPerHour {
			if !l.capped[ch] {
				l.capped[ch] = true
				l.Log.Info("a device key came from too many addresses this hour; the rest are not recorded", "credential", cred, "limit", MaxPerHour)
			}
			return
		}
		l.perHour[ch]++
		r = &Record{Credential: cred, Hour: hour, Source: k.source}
		l.totals[k] = r
		l.f.Totals = append(l.f.Totals, r)
		l.fresh = true
	}
	r.Connections += conns
	r.Bytes += bytes
	r.Minutes |= 1 << uint(at.Sub(hour)/time.Minute)
	l.dirty[k], l.changed = true, true
}

// Tick queues changed totals every few minutes, within a minute of a new
// source and when the hour ends, forgets the totals of hours before the
// last, and writes the file.
func (l *Log) Tick(now time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	now = now.UTC()
	hour := now.Truncate(time.Hour)
	since := now.Sub(l.queuedAt)
	if since >= queueEvery || (l.fresh && since >= newEvery) || l.queuedAt.UTC().Truncate(time.Hour) != hour {
		l.queueLocked(now)
	}
	// Totals of hours before the previous one are queued; a connection
	// that moves bytes later counts them in its current hour.
	keep := l.f.Totals[:0]
	for _, r := range l.f.Totals {
		if r.Hour.Before(hour.Add(-time.Hour)) && !l.dirty[r.key()] {
			delete(l.totals, r.key())
			ch := credHour{r.Credential, r.Hour.Unix()}
			if l.perHour[ch]--; l.perHour[ch] <= 0 {
				delete(l.perHour, ch)
				delete(l.capped, ch)
			}
			l.changed = true
			continue
		}
		keep = append(keep, r)
	}
	clear(l.f.Totals[len(keep):])
	l.f.Totals = keep
	if l.changed && now.Sub(l.savedAt) >= saveEvery {
		l.saveLocked(now)
	}
}

// queueLocked queues every changed total. l.mu is held.
func (l *Log) queueLocked(now time.Time) {
	l.queuedAt, l.fresh = now, false
	if len(l.dirty) == 0 {
		return
	}
	replaced := map[key]bool{}
	for k := range l.dirty {
		replaced[k] = true
	}
	q := l.f.Queue[:0]
	for _, r := range l.f.Queue {
		if !replaced[r.key()] && now.Sub(r.Hour) <= maxAge {
			q = append(q, r)
		}
	}
	for _, r := range l.f.Totals {
		if l.dirty[r.key()] {
			c := *r
			c.Seq = l.f.NextSeq
			l.f.NextSeq++
			q = append(q, c)
		}
	}
	if len(q) > maxQueued {
		l.f.Dropped += uint64(len(q) - maxQueued)
		q = q[len(q)-maxQueued:]
	}
	l.f.Queue = q
	clear(l.dirty)
	l.changed = true
	// Saved at once: the totals on disk are never below what was queued.
	l.saveLocked(now)
	select {
	case l.added <- struct{}{}:
	default:
	}
}

func (l *Log) saveLocked(now time.Time) {
	l.savedAt = now
	if l.closed {
		return
	}
	if err := state.WriteJSON(l.path(), l.f, 0o600); err != nil {
		l.Log.Error("could not save device sources", "err", err)
		return
	}
	l.changed = false
}

// Run ticks until ctx ends, then queues and saves what changed.
func (l *Log) Run(ctx context.Context) {
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			l.mu.Lock()
			l.load()
			l.queueLocked(clock.Now().UTC())
			if l.changed {
				l.saveLocked(clock.Now())
			}
			l.mu.Unlock()
			return
		case <-t.C:
			l.Tick(clock.Now())
		}
	}
}

// Pending returns up to max queued records, oldest first.
func (l *Log) Pending(max int) []Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	n := min(len(l.f.Queue), max)
	return append([]Record(nil), l.f.Queue[:n]...)
}

func (l *Log) ack(through uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	q := l.f.Queue[:0]
	for _, r := range l.f.Queue {
		if r.Seq > through {
			q = append(q, r)
		}
	}
	if len(q) == len(l.f.Queue) {
		return
	}
	l.f.Queue = q
	l.changed = true
	l.saveLocked(clock.Now())
}

// Report sends queued records on the ReportDeviceSources stream until ctx
// ends or the stream fails. A control plane that does not take them is
// asked again after an hour; the records wait in the queue.
func (l *Log) Report(ctx context.Context, client agentv1.AgentControlClient) error {
	l.mu.Lock()
	l.load()
	added := l.added
	l.mu.Unlock()
	st, err := client.ReportDeviceSources(ctx)
	if err != nil {
		return l.refused(ctx, err)
	}
	for {
		batch := l.Pending(500)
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
		msg := &agentv1.DeviceSourceBatch{}
		for i := range batch {
			msg.Hours = append(msg.Hours, batch[i].proto())
		}
		if err := st.Send(msg); err != nil {
			if _, rerr := st.Recv(); rerr != nil {
				err = rerr // the stream's status says why
			}
			return l.refused(ctx, err)
		}
		ack, err := st.Recv()
		if err != nil {
			return l.refused(ctx, err)
		}
		l.ack(ack.AckedThroughSequence)
	}
}

// refused waits before a control plane that does not take device sources
// is asked again.
func (l *Log) refused(ctx context.Context, err error) error {
	if status.Code(err) != codes.Unimplemented {
		return err
	}
	l.mu.Lock()
	queued := len(l.f.Queue)
	l.mu.Unlock()
	l.Log.Info("the control plane does not take device sources yet; asking again in an hour", "queued", queued)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(unimplementedWait):
	}
	return err
}
