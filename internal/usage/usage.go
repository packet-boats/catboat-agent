// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package usage meters subscriber traffic at the ingress and enforces the
// limits the Agent must keep on its own: local budget slices, expiry and
// max_ips_per_device.
//
// Counters come from the SSM API every 10 seconds. They are cumulative per
// user and reset whenever a user is re-added or the engine restarts, so each
// reading is filed under a source instance made of the engine's GetStartedAt
// and the user's add generation. The Agent turns readings
// into monotonic snapshots, persists them and reports them until the control
// plane acknowledges them; the control plane counts each byte once.
package usage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/auditlog"
	"github.com/packet-boats/catboat-agent/internal/clock"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
	"github.com/packet-boats/catboat-agent/internal/sources"
	"github.com/packet-boats/catboat-agent/internal/state"
)

// Interval is the SSM polling period: at most one interval is lost when
// the engine crashes. Labs shorten it with catboat-agent run
// --dev-usage-interval.
var Interval = 10 * time.Second

// maxQueue is the length at which the snapshot queue is compacted. Snapshots
// are cumulative, so dropping the ones between two kept snapshots of the same
// source loses no bytes; boundary snapshots are always kept.
const maxQueue = 5000

// Engine is what the service needs from the sing-box driver.
type Engine interface {
	WithSSM(fn func(v singbox.View) error) error
	Resync(ctx context.Context) error
}

type Service struct {
	StateDir string
	Log      *slog.Logger
	Audit    *auditlog.Log
	// Sources totals where each device key's connections come from; nil
	// records nothing.
	Sources    *sources.Log
	Interfaces []string // hop_interface meters; empty: every interface except lo
	// Chaos makes the reporter shuffle and repeat batches (lab tests only).
	Chaos bool

	engine Engine

	mu       sync.Mutex
	st       *persisted
	pending  map[string]int64     // credential -> quota bytes seen in connection events since its last SSM reading
	readAt   map[string]time.Time // credential -> when its last SSM reading was taken
	blocked  map[string]string
	failedAt time.Time // when the engine last failed to take the local policy; zero once it took it
	kickc    chan struct{}
	queued   chan struct{}
	lowAsked map[string]lowAsk
	statusFn func(*agentv1.BudgetStatus)
	trk      *tracker
	// frozen stops polling and saving, once the Host is removed and its
	// state is about to be deleted.
	frozen bool

	// kept are acknowledged snapshots, reported again after a restore
	// (kept.go).
	kept      []snapshot
	keptDirty bool
	keptSaved time.Time
}

type persisted struct {
	// Generations counts SSM adds per "<inbound tag>/<credential>".
	Generations map[string]uint64  `json:"generations"`
	Sources     map[string]*source `json:"sources"` // meter key -> current source instance
	Queue       []snapshot         `json:"queue"`
	NextBatch   uint64             `json:"next_batch"`
	Policy      policy             `json:"policy"`
	Users       map[string]meta    `json:"users"` // credential -> limits from the control plane
	Budgets     *budgetSet         `json:"budgets,omitempty"`
	// Used is quota bytes per credential and period at this Host.
	Used map[string]map[string]int64 `json:"used"`
	// Audited remembers local audit events that must be written only once.
	Audited map[string]bool `json:"audited"`
	// LastContact is the business time of the last heartbeat the control
	// plane acknowledged; FailClosed is whether the offline limit holds.
	LastContact time.Time `json:"last_contact,omitzero"`
	FailClosed  bool      `json:"fail_closed,omitempty"`
	// Ending are graces that ended whose devices' older connections are
	// still to be closed (grace.go).
	Ending []graceEnd `json:"ending,omitempty"`
}

type source struct {
	Instance  string `json:"instance"`
	StartedAt int64  `json:"started_at"`
	Seq       uint64 `json:"seq"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
	CUp       int64  `json:"cup"`
	CDown     int64  `json:"cdown"`
	RemUp     int64  `json:"rem_up,omitempty"` // remainders of the factor conversion
	RemDown   int64  `json:"rem_down,omitempty"`
}

type snapshot struct {
	MeterID    string    `json:"meter_id"`
	Class      string    `json:"class"`
	Credential string    `json:"credential,omitempty"`
	Route      string    `json:"route,omitempty"`
	Interface  string    `json:"interface,omitempty"`
	Kind       string    `json:"kind"`
	Instance   string    `json:"instance"`
	StartedAt  int64     `json:"started_at"`
	Seq        uint64    `json:"seq"`
	At         time.Time `json:"at"`
	Up         int64     `json:"up"`
	Down       int64     `json:"down"`
	CUp        int64     `json:"cup"`
	CDown      int64     `json:"cdown"`
	PolicyRev  uint64    `json:"policy_rev"`
	Revision   uint64    `json:"revision"`
	Boundary   bool      `json:"boundary,omitempty"`
	Batch      uint64    `json:"batch,omitempty"` // in flight in this batch
}

type policy struct {
	Timezone        string            `json:"timezone"`
	Anchor          uint32            `json:"anchor"`
	PolicyRev       uint64            `json:"policy_rev"`
	Factors         map[string]uint32 `json:"factors"`
	FailClosedHours uint32            `json:"fail_closed_hours,omitempty"` // 0: fail-open
}

type meta struct {
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	MaxIPs    uint32     `json:"max_ips,omitempty"`
	V6Prefix  uint32     `json:"ipv6_prefix,omitempty"` // max_ips counts IPv6 sources by this prefix; 0 is 64
	// Graces are the previous keys after a routine rotation, by inbound
	// tag, on inbounds other than shared listeners.
	Graces map[string]*grace `json:"graces,omitempty"`
	// Previous is the one grace per device that Agents up to 1.1.0-beta.1
	// kept, whichever inbound it was for. The next user set moves it to
	// Graces (settlePrevious).
	Previous *grace `json:"previous,omitempty"`
	// Listeners are the previous credentials on shared listeners, by
	// listener tag and route instance.
	Listeners map[string]map[string]*grace `json:"listeners,omitempty"`
}

func (s *Service) path() string { return filepath.Join(s.StateDir, "usage.json") }

// Open loads the persisted state. It must be called before the driver starts
// the engine, because the driver's hooks use it.
func (s *Service) Open(engine Engine) error {
	s.engine = engine
	s.st = &persisted{}
	if err := state.ReadJSON(s.path(), s.st); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("usage state: %w", err)
	}
	if s.st.Generations == nil {
		s.st.Generations = map[string]uint64{}
	}
	if s.st.Sources == nil {
		s.st.Sources = map[string]*source{}
	}
	if s.st.Users == nil {
		s.st.Users = map[string]meta{}
	}
	if s.st.Used == nil {
		s.st.Used = map[string]map[string]int64{}
	}
	if s.st.Audited == nil {
		s.st.Audited = map[string]bool{}
	}
	if s.st.Policy.Timezone == "" {
		s.st.Policy.Timezone = "UTC"
	}
	for i := range s.st.Queue {
		s.st.Queue[i].Batch = 0 // nothing is in flight after a restart
	}
	if err := s.openKept(); err != nil {
		// Only needed after a restore of the control plane.
		s.Log.Warn("kept usage snapshots unreadable; starting without them", "err", err)
		s.kept = nil
	}
	s.pending = map[string]int64{}
	s.readAt = map[string]time.Time{}
	s.blocked = map[string]string{}
	s.lowAsked = map[string]lowAsk{}
	s.kickc = make(chan struct{}, 1)
	s.queued = make(chan struct{}, 1)
	s.trk = &tracker{svc: s}
	s.blocked = s.computeBlocked(clock.Now())
	return nil
}

// save persists the state; the caller holds s.mu.
func (s *Service) save() {
	if s.frozen {
		return
	}
	if err := state.WriteJSON(s.path(), s.st, 0o600); err != nil {
		s.Log.Error("could not save usage state", "err", err)
	}
}

func (s *Service) kick() {
	select {
	case s.kickc <- struct{}{}:
	default:
	}
}

// OnBudgetStatus sets where unsolicited budget reports go (the control
// stream).
func (s *Service) OnBudgetStatus(fn func(*agentv1.BudgetStatus)) {
	s.mu.Lock()
	s.statusFn = fn
	s.mu.Unlock()
}

func genKey(tag, cred string) string { return tag + "/" + cred }

// ingressKey is the meter of an engine user: per route and key, the same
// whether the route has a listener of its own or shares one.
func ingressKey(in singbox.ManagedInbound, user string) string {
	r := in.Route(user)
	if r == "" {
		r = in.InboundTag
	}
	return "si/" + r + "/" + keyUser(user)
}

func (s *Service) factor(route string) int64 {
	if f, ok := s.st.Policy.Factors[route]; ok {
		return int64(f)
	}
	return 1000
}

func (s *Service) location() *time.Location {
	if loc, err := time.LoadLocation(s.st.Policy.Timezone); err == nil {
		return loc
	}
	return time.UTC
}

// nextMidnight is the next day boundary in the billing time zone; period
// boundaries are midnights too.
func (s *Service) nextMidnight(now time.Time) time.Time {
	t := now.In(s.location())
	return time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, t.Location())
}

// Run polls the counters and re-evaluates the local policy until ctx ends.
func (s *Service) Run(ctx context.Context) {
	go s.trk.run(ctx)
	next := nextReading(clock.Now())
	enforceTick := time.NewTicker(time.Second)
	defer enforceTick.Stop()
	for {
		s.mu.Lock()
		now := clock.Now()
		// A clock that was set back (NTP, an operator) leaves next too far
		// ahead: no reading may wait longer than an interval.
		if next.Sub(now) > Interval {
			next = nextReading(now)
		}
		boundary := s.nextMidnight(now.Add(-time.Millisecond))
		s.mu.Unlock()
		at, isBoundary := next, false
		if !boundary.After(next) && boundary.After(now.Add(-Interval)) {
			at, isBoundary = boundary, true
		}
		// From the same now that next was checked against: a clock set back
		// between two readings of it would make this wait as long as the step.
		timer := time.NewTimer(max(at.Sub(now), 0))
	inner:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-enforceTick.C:
				s.enforce(ctx)
			case <-s.kickc:
				s.enforce(ctx)
			case <-timer.C:
				break inner
			}
		}
		if err := s.Poll(ctx, isBoundary); err != nil {
			s.Log.Debug("usage poll skipped", "err", err)
		}
		s.enforce(ctx)
		if !isBoundary {
			next = next.Add(Interval)
			if n := clock.Now(); next.Before(n) {
				next = nextReading(n)
			}
		}
	}
}

// nextReading is the first multiple of Interval after now.
func nextReading(now time.Time) time.Time {
	return now.Truncate(Interval).Add(Interval)
}

var errEpochChanged = errors.New("engine restarted during the reading")

var errFrozen = errors.New("usage is no longer read: the Host was removed")

// Poll reads every counter once.
func (s *Service) Poll(ctx context.Context, boundary bool) error {
	s.mu.Lock()
	frozen := s.frozen
	s.mu.Unlock()
	if frozen {
		return errFrozen
	}
	err := s.engine.WithSSM(func(v singbox.View) error {
		return s.pollLocked(ctx, v, boundary, "")
	})
	s.pollInterfaces(boundary)
	s.mu.Lock()
	if boundary {
		s.markBoundary()
	}
	s.save()
	s.mu.Unlock()
	s.notifyQueued()
	return err
}

// pollLocked reads the SSM counters of the ingress inbounds; only names
// (if set) is read. The caller holds the driver's SSM lock.
func (s *Service) pollLocked(ctx context.Context, v singbox.View, boundary bool, only string) error {
	if v.Release == nil {
		return nil
	}
	started := v.StartedAt
	if v.HasAPI {
		t, err := v.API.StartedAt(ctx)
		if err != nil {
			return err
		}
		started = t
	}
	type reading struct {
		in    singbox.ManagedInbound
		users []singbox.SSMUser
		at    time.Time
	}
	var rs []reading
	for _, in := range v.Release.ManagedInbounds {
		if !in.Ingress {
			continue
		}
		at := time.Now()
		st, err := singbox.SSM{Port: in.SSMPort, Path: in.SSMPath}.Stats(ctx)
		if err != nil {
			return err
		}
		rs = append(rs, reading{in, st.Users, at})
	}
	if v.HasAPI {
		if t, err := v.API.StartedAt(ctx); err != nil || t != started {
			return errEpochChanged
		}
	}
	at := clock.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	for _, r := range rs {
		for _, u := range r.users {
			if only != "" && u.Username != only {
				continue
			}
			s.recordIngress(r.in, u, started, v.Release.Revision, at, boundary)
			seen[device(u.Username)] = true
			s.readAt[device(u.Username)] = r.at
		}
	}
	for cred := range seen {
		s.pending[cred] = 0 // calibrated against SSM
	}
	return nil
}

// recordIngress files one user's reading; the caller holds s.mu.
func (s *Service) recordIngress(in singbox.ManagedInbound, u singbox.SSMUser, started int64, rev uint64, at time.Time, boundary bool) {
	gk := genKey(in.InboundTag, u.Username)
	key := ingressKey(in, u.Username)
	inst := fmt.Sprintf("%d:%d", started, s.st.Generations[gk])
	src := s.st.Sources[key]
	if src == nil || src.Instance != inst {
		src = &source{Instance: inst, StartedAt: started}
		s.st.Sources[key] = src
	}
	if u.UplinkBytes < src.Up || u.DownlinkBytes < src.Down {
		// The counters went back without an add we saw: start a new
		// generation so the control plane does not see a regression.
		s.Log.Warn("SSM counters went back; starting a new generation", "user", u.Username, "inbound", in.InboundTag)
		s.st.Generations[gk]++
		inst = fmt.Sprintf("%d:%d", started, s.st.Generations[gk])
		src = &source{Instance: inst, StartedAt: started}
		s.st.Sources[key] = src
	}
	dUp, dDown := u.UplinkBytes-src.Up, u.DownlinkBytes-src.Down
	if dUp == 0 && dDown == 0 && src.Seq > 0 {
		return
	}
	route := in.Route(u.Username)
	f := s.factor(route)
	cu := (dUp*f + src.RemUp) / 1000
	src.RemUp = (dUp*f + src.RemUp) % 1000
	cd := (dDown*f + src.RemDown) / 1000
	src.RemDown = (dDown*f + src.RemDown) % 1000
	src.Up, src.Down = u.UplinkBytes, u.DownlinkBytes
	src.CUp += cu
	src.CDown += cd
	src.Seq++
	s.st.Queue = append(s.st.Queue, snapshot{
		MeterID: key, Class: "subscriber_ingress", Credential: device(u.Username), Route: route,
		Kind: "ssm-api", Instance: src.Instance, StartedAt: started, Seq: src.Seq, At: at,
		Up: src.Up, Down: src.Down, CUp: src.CUp, CDown: src.CDown, PolicyRev: s.st.Policy.PolicyRev,
		Revision: rev, Boundary: boundary,
	})
	s.addUsed(device(u.Username), at, cu+cd)
	s.compact()
}

// markBoundary keeps the latest queued snapshot of every source through
// compaction, so bytes before a day boundary stay on their day.
func (s *Service) markBoundary() {
	last := map[string]int{}
	for i, q := range s.st.Queue {
		last[q.MeterID+"|"+q.Instance] = i
	}
	for _, i := range last {
		s.st.Queue[i].Boundary = true
	}
}

func (s *Service) compact() {
	if len(s.st.Queue) <= maxQueue {
		return
	}
	last := map[string]int{}
	for i, q := range s.st.Queue {
		last[q.MeterID+"|"+q.Instance] = i
	}
	out := s.st.Queue[:0]
	for i, q := range s.st.Queue {
		if q.Boundary || q.Batch != 0 || last[q.MeterID+"|"+q.Instance] == i {
			out = append(out, q)
		}
	}
	s.st.Queue = out
}

func (s *Service) notifyQueued() {
	select {
	case s.queued <- struct{}{}:
	default:
	}
}

// OpenConnections is how many connections the engine has open, as the
// connection events tell.
func (s *Service) OpenConnections() int { return s.trk.open() }

// --- driver hooks ---

// Effective implements singbox.Hooks. Only fail-closed holds users.
func (s *Service) Effective(in singbox.ManagedInbound, users map[string]string) (allowed, held map[string]string) {
	if !in.Ingress {
		return users, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := clock.Now()
	allowed, held = make(map[string]string, len(users)), map[string]string{}
	for name, psk := range users {
		d := device(name)
		reason, blocked := s.blocked[d]
		if blocked && reason != offlineReason {
			continue
		}
		if k := keyUser(name); d != k {
			// A previous key works while its grace lasts and the
			// device has its new key here, on the same route.
			own := d + strings.TrimPrefix(name, k)
			if _, ok := users[own]; !ok || !s.previousLive(in, name, now) {
				continue
			}
		}
		if blocked {
			held[name] = psk
		} else {
			allowed[name] = psk
		}
	}
	return allowed, held
}

// BeforeAdd implements singbox.Hooks: a new generation, persisted before the
// add so a crash can never reuse it.
func (s *Service) BeforeAdd(in singbox.ManagedInbound, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Generations[genKey(in.InboundTag, name)]++
	s.save()
}

// BeforeRemove implements singbox.Hooks: the user's final snapshot.
func (s *Service) BeforeRemove(ctx context.Context, v singbox.View, in singbox.ManagedInbound, name string) {
	if !in.Ingress {
		return
	}
	if err := s.pollLocked(ctx, v, false, name); err != nil {
		s.Log.Warn("final snapshot before removing a user failed", "user", name, "err", err)
	}
	s.mu.Lock()
	s.save()
	s.mu.Unlock()
	s.notifyQueued()
}

// AfterRemove implements singbox.Hooks: close what the delete left open.
// Fail-closed keeps existing connections, so they stay (only an engine
// without route tags has its users deleted then).
func (s *Service) AfterRemove(ctx context.Context, v singbox.View, in singbox.ManagedInbound, name string) {
	if !in.Ingress || !v.HasAPI {
		return
	}
	s.mu.Lock()
	keep := s.blocked[device(name)] == offlineReason
	s.mu.Unlock()
	if keep {
		return
	}
	n := s.trk.closeUser(ctx, v.API, in.Tags(), name)
	if n > 0 {
		s.Log.Info("closed connections of a removed user", "user", name, "inbound", in.InboundTag, "connections", n)
	}
}

// BeforeStop implements singbox.Hooks: final snapshots before a planned stop
// and before the Agent exits.
func (s *Service) BeforeStop(ctx context.Context, v singbox.View) {
	if err := s.pollLocked(ctx, v, false, ""); err != nil {
		s.Log.Warn("final snapshots before stopping the engine failed", "err", err)
	}
	s.mu.Lock()
	s.save()
	s.mu.Unlock()
	s.notifyQueued()
}

// Started implements singbox.Hooks: follow the new engine's connections.
func (s *Service) Started(v singbox.View) {
	s.trk.restart(v)
}

// --- control plane input ---

// SetUsers records the limits and previous keys that came with a user set.
func (s *Service) SetUsers(inbounds []*agentv1.ManagedInbound) {
	s.mu.Lock()
	now := clock.Now()
	previous := map[string]bool{} // see settlePrevious
	for _, in := range inbounds {
		for _, u := range in.Users {
			m := meta{MaxIPs: u.MaxIps, V6Prefix: u.Ipv6SourcePrefix}
			if u.ExpiresAt != nil {
				t := u.ExpiresAt.AsTime()
				m.ExpiresAt = &t
			}
			// An inbound speaks for its own graces: a shared listener for
			// its routes, the others for the device's key on them.
			was := s.st.Users[u.Name]
			m.Graces, m.Previous, m.Listeners = was.Graces, was.Previous, was.Listeners
			switch {
			case in.Ingress && len(in.ListenerRoutes) > 0:
				s.setPreviousListener(u.Name, in.InboundTag, u.Previous, &m, now)
			case in.Ingress:
				s.setPrevious(u.Name, in.InboundTag, u.Previous, &m, now)
				previous[u.Name] = previous[u.Name] || m.Graces[in.InboundTag] != nil
			}
			s.st.Users[u.Name] = m
		}
	}
	s.settlePrevious(previous)
	s.blocked = s.computeBlocked(clock.Now())
	s.save()
	s.mu.Unlock()
}

// SetPolicy applies a PolicySnapshot.
func (s *Service) SetPolicy(p *agentv1.PolicySnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tz := p.BillingTimezone
	if _, err := time.LoadLocation(tz); err != nil || tz == "" {
		tz = "UTC"
	}
	s.st.Policy = policy{Timezone: tz, Anchor: p.PeriodAnchorDay, PolicyRev: p.ChargePolicyRev, Factors: p.ChargeFactorMilli,
		FailClosedHours: p.OfflineFailClosedHours}
	s.save()
}

// sortedQueue returns the queue indexes of unsent snapshots, oldest first.
func (s *Service) unsent(max int) []int {
	var idx []int
	for i, q := range s.st.Queue {
		if q.Batch == 0 {
			idx = append(idx, i)
			if len(idx) == max {
				break
			}
		}
	}
	sort.Ints(idx)
	return idx
}

// Drain freezes the service and waits until every queued snapshot was
// acknowledged, or until timeout, for a Host that is removed: nothing is
// read or saved after it, and it reports whether the queue emptied. The
// engine is stopped first, so its final snapshots are in the queue.
func (s *Service) Drain(ctx context.Context, timeout time.Duration) bool {
	s.mu.Lock()
	s.frozen = true
	s.mu.Unlock()
	deadline := time.Now().Add(timeout)
	for {
		s.mu.Lock()
		n := len(s.st.Queue)
		s.mu.Unlock()
		if n == 0 {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		s.notifyQueued()
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
}
