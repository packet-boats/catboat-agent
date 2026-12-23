// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
)

// A device's previous key, after a routine rotation, is a second engine user
// on each ingress inbound, named after the device and the key. Everything
// the Agent counts per device (usage, budgets, max_ips and device sources)
// goes to the device, so the two users count as one.

// PreviousName is the engine user that carries a device's previous key: the
// device's name, "~" and the start of a digest of the key, so the key of a
// later rotation is a new user. On a shared listener "@<route instance>"
// follows. Device names are IDs and never hold "~" or "@".
func PreviousName(cred string, p *agentv1.PreviousKey) string {
	h := sha256.New()
	h.Write([]byte(p.UserPsk))
	tags := make([]string, 0, len(p.InboundCredentials))
	for t := range p.InboundCredentials {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	for _, t := range tags {
		h.Write([]byte{0})
		h.Write([]byte(t))
		h.Write([]byte{0})
		h.Write([]byte(p.InboundCredentials[t]))
	}
	// Listener credentials only count when there are any, so the names of
	// the previous keys given before shared listeners stay the same.
	ls := make([]string, 0, len(p.ListenerUsers))
	for _, l := range p.ListenerUsers {
		ls = append(ls, l.ListenerTag+"\x00"+l.RouteInstanceId+"\x00"+l.Credential)
	}
	sort.Strings(ls)
	for _, l := range ls {
		h.Write([]byte{1})
		h.Write([]byte(l))
	}
	return cred + "~" + hex.EncodeToString(h.Sum(nil)[:6])
}

// device is the device an engine user belongs to.
func device(name string) string {
	if i := strings.IndexAny(name, "~@"); i >= 0 {
		return name[:i]
	}
	return name
}

// keyUser is an engine user without its route: the device's own user or
// its previous key's, the same on every route.
func keyUser(name string) string {
	n, _ := singbox.SplitUser(name)
	return n
}

// grace is a device's previous key at this Host.
type grace struct {
	Name string `json:"name"` // the engine user
	// Since is when this Agent first had the new key. The device's
	// connections opened before it used an older key.
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
	Ended bool      `json:"ended,omitempty"`
}

// graceEnd is a grace that ended: the device's connections opened before
// Before are still to be closed.
type graceEnd struct {
	Credential string    `json:"credential"`
	Before     time.Time `json:"before"`
}

// setPrevious records the previous key a user set gives a device, or
// that it gives none, and ends a grace it replaces. The caller holds s.mu.
func (s *Service) setPrevious(cred string, p *agentv1.PreviousKey, m *meta, now time.Time) {
	old := s.st.Users[cred].Previous
	if p == nil || p.Until == nil {
		if old != nil && !old.Ended {
			s.endGraceLocked(cred, old)
		}
		return
	}
	g := &grace{Name: PreviousName(cred, p), Since: now, Until: p.Until.AsTime()}
	switch {
	case old != nil && old.Name == g.Name:
		g.Since, g.Ended = old.Since, old.Ended
	case old != nil && !old.Ended:
		s.endGraceLocked(cred, old)
	}
	if !g.Ended && !now.Before(g.Until) {
		s.endGraceLocked(cred, g)
	}
	m.Previous = g
}

// endGraceLocked ends a grace. The previous key's user leaves the engine at
// the next sync, which closes its connections, and the device's connections
// opened before the rotation are closed by the next enforcement. The caller
// holds s.mu.
func (s *Service) endGraceLocked(cred string, g *grace) {
	g.Ended = true
	s.st.Ending = append(s.st.Ending, graceEnd{Credential: cred, Before: g.Since})
	s.Log.Info("a device's previous key no longer works at this Host", "credential", cred)
	s.kick()
}

// endGraces ends the graces that ran out at now and says whether any did.
// The caller holds s.mu.
func (s *Service) endGraces(now time.Time) bool {
	ended := false
	for cred, m := range s.st.Users {
		if g := m.Previous; g != nil && !g.Ended && !now.Before(g.Until) {
			s.endGraceLocked(cred, g)
			ended = true
		}
	}
	return ended
}

// previousLive says whether name is a device's previous key that still
// works at now. The caller holds s.mu.
func (s *Service) previousLive(name string, now time.Time) bool {
	g := s.st.Users[device(name)].Previous
	return g != nil && g.Name == name && !g.Ended && now.Before(g.Until)
}

// closeEnded closes the connections that devices opened with a key whose
// grace ended. Without a running engine there are none.
func (s *Service) closeEnded(ctx context.Context) {
	s.mu.Lock()
	ending := append([]graceEnd(nil), s.st.Ending...)
	s.mu.Unlock()
	if len(ending) == 0 {
		return
	}
	err := s.engine.WithSSM(func(v singbox.View) error {
		if v.Release == nil || !v.HasAPI {
			return nil
		}
		for _, e := range ending {
			n := 0
			for _, in := range v.Release.ManagedInbounds {
				if in.Ingress {
					n += s.trk.closeBefore(ctx, v.API, in.Tags(), e.Credential, e.Before)
				}
			}
			if n > 0 {
				s.Log.Info("closed connections opened with a device's previous key", "credential", e.Credential, "connections", n)
			}
		}
		return nil
	})
	if err != nil {
		s.Log.Warn("could not close the connections of a previous key", "err", err)
		return
	}
	s.mu.Lock()
	s.st.Ending = s.st.Ending[len(ending):]
	s.save()
	s.mu.Unlock()
}
