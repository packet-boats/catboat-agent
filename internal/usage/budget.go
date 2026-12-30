// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"time"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/clock"
)

// A budget slice is a device's ceiling at this Host for one period. The
// Agent enforces it without the control plane: it counts quota
// bytes per second from connection events, recalibrates against SSM every
// 10 seconds, and blocks the device here when the count reaches the ceiling
// or the slice passes valid_until.

type budgetSet struct {
	IssuedRevision uint64            `json:"issued_revision"`
	Slices         map[string]*slice `json:"slices"` // by credential
}

type slice struct {
	ID         string    `json:"id"`
	Credential string    `json:"credential"`
	Period     string    `json:"period"`
	Ceiling    int64     `json:"ceiling"`
	Base       int64     `json:"base"` // the control plane's count when issued
	ValidFrom  time.Time `json:"valid_from"`
	ValidUntil time.Time `json:"valid_until"`
	Next       *slice    `json:"next,omitempty"`
}

// lowMark is the remaining amount at which the Agent asks for a rebalance.
const lowMark = 4 << 20

func toSlice(b *agentv1.QuotaBudget) *slice {
	if b == nil {
		return nil
	}
	return &slice{ID: b.BudgetId, Credential: b.CredentialId, Period: b.Period, Ceiling: b.Bytes, Base: b.UsedBytes,
		ValidFrom: b.ValidFrom.AsTime(), ValidUntil: b.ValidUntil.AsTime(), Next: toSlice(b.NextPeriod)}
}

// current returns the slice that applies at t; ok is false for a device
// without a hard limit.
func (s *Service) current(cred string, t time.Time) (*slice, bool) {
	if s.st.Budgets == nil {
		return nil, false
	}
	b := s.st.Budgets.Slices[cred]
	if b == nil {
		return nil, false
	}
	if b.Next != nil && !t.Before(b.Next.ValidFrom) {
		return b.Next, true
	}
	return b, true
}

func (s *Service) used(cred, period string) int64 {
	return s.st.Used[cred][period]
}

// addUsed counts quota bytes against the period that was current at at.
func (s *Service) addUsed(cred string, at time.Time, n int64) {
	b, ok := s.current(cred, at)
	if !ok || n == 0 {
		return
	}
	if s.st.Used[cred] == nil {
		s.st.Used[cred] = map[string]int64{}
	}
	s.st.Used[cred][b.Period] += n
}

// ApplyBudgets replaces all slices (QuotaBudgetUpdate) and answers with what
// the Agent holds.
func (s *Service) ApplyBudgets(ctx context.Context, u *agentv1.QuotaBudgetUpdate) *agentv1.BudgetStatus {
	s.mu.Lock()
	set := &budgetSet{IssuedRevision: u.IssuedRevision, Slices: map[string]*slice{}}
	keep := map[string]map[string]bool{}
	now := clock.Now()
	for _, b := range u.Budgets {
		sl := toSlice(b)
		set.Slices[sl.Credential] = sl
		cur := sl
		if sl.Next != nil && !now.Before(sl.Next.ValidFrom) {
			cur = sl.Next
		}
		for p := sl; p != nil; p = p.Next {
			if s.st.Used[p.Credential] == nil {
				s.st.Used[p.Credential] = map[string]int64{}
			}
			// The base is the control plane's count, which may already hold
			// bytes this Agent reported from connection events but has not
			// calibrated against SSM yet (pending); count those once.
			pend := int64(0)
			if p == cur {
				pend = s.pending[p.Credential]
			}
			if s.st.Used[p.Credential][p.Period]+pend < p.Base {
				s.st.Used[p.Credential][p.Period] = p.Base - pend
			}
			if keep[p.Credential] == nil {
				keep[p.Credential] = map[string]bool{}
			}
			keep[p.Credential][p.Period] = true
		}
	}
	// Forget counts of periods no slice refers to any more.
	for cred, per := range s.st.Used {
		for p := range per {
			if !keep[cred][p] {
				delete(per, p)
			}
		}
		if len(per) == 0 {
			delete(s.st.Used, cred)
		}
	}
	s.st.Budgets = set
	s.save()
	s.mu.Unlock()
	s.enforce(ctx)
	return s.Status()
}

// Status reports every slice the Agent holds.
func (s *Service) Status() *agentv1.BudgetStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := clock.Now()
	st := &agentv1.BudgetStatus{}
	if s.st.Budgets == nil {
		return st
	}
	st.IssuedRevision = s.st.Budgets.IssuedRevision
	for cred := range s.st.Budgets.Slices {
		b, _ := s.current(cred, now)
		used := s.used(cred, b.Period) + s.pending[cred]
		st.Budgets = append(st.Budgets, &agentv1.BudgetUse{BudgetId: b.ID, CredentialId: cred, Period: b.Period,
			UsedBytes: used, Exhausted: used >= b.Ceiling, Expired: !now.Before(b.ValidUntil)})
	}
	return st
}

// computeBlocked lists the devices the local policy blocks at now, with the
// reason. The caller holds s.mu.
func (s *Service) computeBlocked(now time.Time) map[string]string {
	out := map[string]string{}
	for cred, m := range s.st.Users {
		if m.ExpiresAt != nil && !now.Before(*m.ExpiresAt) {
			out[cred] = "expired"
		}
	}
	if s.st.Budgets != nil {
		for cred := range s.st.Budgets.Slices {
			if _, ok := out[cred]; ok {
				continue
			}
			b, _ := s.current(cred, now)
			switch {
			case !now.Before(b.ValidUntil):
				out[cred] = "budget_expired"
			case s.used(cred, b.Period)+s.pending[cred] >= b.Ceiling:
				out[cred] = "quota_exhausted"
			}
		}
	}
	if s.offline(now) {
		for cred := range s.st.Users {
			if _, ok := out[cred]; !ok {
				out[cred] = offlineReason
			}
		}
	}
	return out
}

// lowAsk is the last rebalance request for a credential.
type lowAsk struct {
	at   time.Time
	used int64
}

// askLow says whether to ask for a rebalance now for a slice that runs low:
// at most once a second, which is how often connection events update the
// count, and only after the device used 64 KiB more. The control plane then
// re-cuts before an active slice runs out, which would close the device's
// connections while quota is left at other slices, and a device near its
// limit that barely moves stays quiet. The caller holds s.mu.
func (s *Service) askLow(cred string, used int64, now time.Time) bool {
	if l, ok := s.lowAsked[cred]; ok && used >= l.used && (now.Sub(l.at) < time.Second || used-l.used < 64<<10) {
		return false
	}
	s.lowAsked[cred] = lowAsk{at: now, used: used}
	return true
}

// eventBytes counts quota bytes from a connection update (per second), so a
// slice runs out within about a second, not at the next SSM reading. The
// update carries the bytes a connection moved between from and to. When an
// SSM reading was taken in between, the reading already holds the bytes
// before it, so only the part after it counts, assuming an even rate over
// the second. Counting the whole update again could cut a device off up to
// a second of traffic before its limit.
func (s *Service) eventBytes(cred, route string, raw int64, from, to time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.current(cred, clock.Now())
	if !ok {
		return
	}
	if read := s.readAt[cred]; !from.IsZero() && from.Before(read) {
		if !to.After(read) {
			return
		}
		raw = int64(float64(raw) * float64(to.Sub(read)) / float64(to.Sub(from)))
	}
	s.pending[cred] += raw * s.factor(route) / 1000
	used := s.used(cred, b.Period) + s.pending[cred]
	if used >= b.Ceiling || b.Ceiling-used < lowMark {
		s.kick()
	}
}

// policyRetry is how long after the engine failed to take the local policy
// it is applied again.
var policyRetry = 30 * time.Second

// enforce re-evaluates the local policy and applies a change to the running
// users at once, and ends the graces of previous keys that ran out.
func (s *Service) enforce(ctx context.Context) {
	s.mu.Lock()
	now := clock.Now()
	nb := s.computeBlocked(now)
	if s.st.FailClosed != s.offline(now) {
		s.offlineChanged(now, s.offline(now))
		s.save()
	}
	// A previous key whose grace ran out leaves the engine at the resync.
	changed := s.endGraces(now) || len(nb) != len(s.blocked)
	for cred, reason := range nb {
		if s.blocked[cred] == reason {
			continue
		}
		changed = true
		s.Log.Info("device blocked at this Host", "credential", cred, "reason", reason)
		if reason == "budget_expired" {
			b, _ := s.current(cred, now)
			key := "budget_expired/" + b.ID
			if !s.st.Audited[key] {
				s.st.Audited[key] = true
				s.Audit.Add("quota.budget.expired", "credential", cred, "succeeded", "valid_until passed",
					map[string]any{"budget_id": b.ID, "period": b.Period, "valid_until": b.ValidUntil.UTC().Format(time.RFC3339)})
			}
		}
	}
	for cred := range s.blocked {
		if _, ok := nb[cred]; !ok {
			changed = true
			s.Log.Info("device unblocked at this Host", "credential", cred)
		}
	}
	s.blocked = nb
	low := false
	if s.st.Budgets != nil {
		for cred := range s.st.Budgets.Slices {
			b, _ := s.current(cred, now)
			used := s.used(cred, b.Period) + s.pending[cred]
			rem := b.Ceiling - used
			if _, blocked := nb[cred]; !blocked && rem < max((b.Ceiling-b.Base)/4, lowMark) && s.askLow(cred, used, now) {
				low = true
			}
		}
	}
	if changed {
		s.save()
	}
	fn := s.statusFn
	again := !s.failedAt.IsZero() && time.Since(s.failedAt) >= policyRetry
	s.mu.Unlock()
	if changed || again {
		failed := time.Time{}
		if err := s.engine.Resync(ctx); err != nil {
			s.Log.Warn("could not apply the local policy to the engine; trying again", "in", policyRetry, "err", err)
			failed = time.Now()
		}
		s.mu.Lock()
		s.failedAt = failed
		s.mu.Unlock()
	}
	s.closeEnded(ctx)
	if (changed || low) && fn != nil {
		fn(s.Status())
	}
}
