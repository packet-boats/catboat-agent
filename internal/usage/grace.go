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

// A device's previous key, after a routine rotation, is a second user on each
// ingress inbound, named after the device and the key. Everything the Agent
// counts per device (usage, budgets, max_ips and device sources) goes to the
// device, so the two users count as one. The driver chooses which of the two
// the engine user already there goes on as (singbox: engineNames): the one
// with its key.

// PreviousName is the user that carries a device's previous key on inbounds
// other than shared listeners: the device's name, "~" and the start
// of a digest of the key, so the key of a later rotation is a new user.
// Device names are IDs and never hold "~" or "@".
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
	return cred + "~" + hex.EncodeToString(h.Sum(nil)[:6])
}

// PreviousListenerName is the user that carries a device's previous
// credential for one route on a shared listener. Its digest covers that
// route's credential alone, so a route that leaves its old credential, or
// whose grace ends, does not touch the device's other routes.
func PreviousListenerName(cred string, l *agentv1.ListenerUser) string {
	h := sha256.New()
	for _, v := range []string{l.ListenerTag, l.RouteInstanceId, l.Credential} {
		h.Write([]byte(v))
		h.Write([]byte{0})
	}
	return singbox.ListenerUserName(cred+"~"+hex.EncodeToString(h.Sum(nil)[:6]), l.RouteInstanceId)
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

// grace is a device's previous key at this Host, or its previous credential
// for one route on a shared listener.
type grace struct {
	Name string `json:"name"` // the user, as in PreviousName
	// Since is when this Agent first had the new key. The device's
	// connections opened before it used an older key.
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
	Ended bool      `json:"ended,omitempty"`
}

// graceEnd is a grace that ended: the connections the device opened before
// Before are still to be closed, on the inbound Tag, and there on Route alone
// when it was one route's on a shared listener. Agents up to 1.1.0-beta.1
// recorded no Tag: then it is every inbound.
type graceEnd struct {
	Credential string    `json:"credential"`
	Tag        string    `json:"tag,omitempty"`
	Route      string    `json:"route,omitempty"`
	Before     time.Time `json:"before"`
}

// setPrevious records the previous key a user set gives a device on the
// inbound tag, or that it gives none, and ends a grace it replaces. Each
// inbound has a grace of its own: the control plane gives a device's previous
// credential on that inbound alone, and it can differ on each. The caller
// holds s.mu.
func (s *Service) setPrevious(cred, tag string, p *agentv1.PreviousKey, m *meta, now time.Time) {
	var next *grace
	if p != nil && p.Until != nil && (p.UserPsk != "" || len(p.InboundCredentials) > 0) {
		next = &grace{Name: PreviousName(cred, p), Until: p.Until.AsTime()}
	}
	old := m.Graces[tag]
	if old == nil && next != nil && m.Previous != nil && m.Previous.Name == next.Name {
		old = m.Previous
	}
	// A copy: the caller's meta shares the map with the recorded one.
	all := map[string]*grace{}
	for t, g := range m.Graces {
		if t != tag {
			all[t] = g
		}
	}
	if g := s.nextGrace(cred, tag, "", old, next, now); g != nil {
		all[tag] = g
	}
	m.Graces = all
}

// settlePrevious lets go of the one grace per device that Agents up to
// 1.1.0-beta.1 kept, for the devices a user set names on inbounds other than
// shared listeners: given is whether it gives the device a previous key on one
// of them. An inbound whose previous key it was goes on with it in Graces
// (setPrevious). When there is none, the grace is over if the set gives the
// device no previous key, and otherwise stays until it runs out, since that
// Agent didn't record the inbound. The caller holds s.mu.
func (s *Service) settlePrevious(given map[string]bool) {
	for cred, some := range given {
		m := s.st.Users[cred]
		if m.Previous == nil {
			continue
		}
		goesOn := false
		for _, g := range m.Graces {
			goesOn = goesOn || g.Name == m.Previous.Name
		}
		if !goesOn && some {
			continue
		}
		if !goesOn && !m.Previous.Ended {
			s.endGraceLocked(cred, "", "", m.Previous)
		}
		m.Previous = nil
		s.st.Users[cred] = m
	}
}

// setPreviousListener is setPrevious for the routes of the shared listener
// tag: the graces of the device's routes on other listeners stay. The caller
// holds s.mu.
func (s *Service) setPreviousListener(cred, tag string, p *agentv1.PreviousKey, m *meta, now time.Time) {
	given := map[string]*grace{} // by route instance
	if p != nil {
		for _, l := range p.ListenerUsers {
			until := l.Until
			if until == nil {
				until = p.Until
			}
			if l.ListenerTag == tag && until != nil && l.Credential != "" {
				given[l.RouteInstanceId] = &grace{Name: PreviousListenerName(cred, l), Until: until.AsTime()}
			}
		}
	}
	routes := map[string]bool{}
	for r := range m.Listeners[tag] {
		routes[r] = true
	}
	for r := range given {
		routes[r] = true
	}
	next := map[string]*grace{}
	for r := range routes {
		if g := s.nextGrace(cred, tag, r, m.Listeners[tag][r], given[r], now); g != nil {
			next[r] = g
		}
	}
	// A copy: the caller's meta shares the map with the recorded one.
	all := map[string]map[string]*grace{}
	for t, gs := range m.Listeners {
		if t != tag {
			all[t] = gs
		}
	}
	if len(next) > 0 {
		all[tag] = next
	}
	m.Listeners = all
}

// nextGrace is the grace that follows old when a user set gives next, or
// nil for none. A grace that is given again keeps its start and stays ended
// if it ended. The caller holds s.mu.
func (s *Service) nextGrace(cred, tag, route string, old, next *grace, now time.Time) *grace {
	if next == nil {
		if old != nil && !old.Ended {
			s.endGraceLocked(cred, tag, route, old)
		}
		return nil
	}
	next.Since = now
	switch {
	case old != nil && old.Name == next.Name:
		next.Since, next.Ended = old.Since, old.Ended
	case old != nil && !old.Ended:
		s.endGraceLocked(cred, tag, route, old)
	}
	if !next.Ended && !now.Before(next.Until) {
		s.endGraceLocked(cred, tag, route, next)
	}
	return next
}

// endGraceLocked ends a grace. The previous key's user leaves the engine at
// the next sync, which closes its connections. The next enforcement closes
// the connections of the device's own user from before the rotation: Agents
// up to 1.0.1 gave that user the new key, so after an update during a grace
// some may be the old key's. The caller holds s.mu.
func (s *Service) endGraceLocked(cred, tag, route string, g *grace) {
	g.Ended = true
	s.st.Ending = append(s.st.Ending, graceEnd{Credential: cred, Tag: tag, Route: route, Before: g.Since})
	s.Log.Info("a device's previous key no longer works at this Host", "credential", cred, "inbound", tag, "route", route)
	s.kick()
}

// endGraces ends the graces that ran out at now and says whether any did.
// The caller holds s.mu.
func (s *Service) endGraces(now time.Time) bool {
	ended := false
	end := func(cred, tag, route string, g *grace) {
		if g != nil && !g.Ended && !now.Before(g.Until) {
			s.endGraceLocked(cred, tag, route, g)
			ended = true
		}
	}
	for cred, m := range s.st.Users {
		end(cred, "", "", m.Previous)
		for tag, g := range m.Graces {
			end(cred, tag, "", g)
		}
		for tag, gs := range m.Listeners {
			for route, g := range gs {
				end(cred, tag, route, g)
			}
		}
	}
	return ended
}

// previousLive says whether name, an engine user on the inbound in, is a
// device's previous key that still works at now. The caller holds s.mu.
func (s *Service) previousLive(in singbox.ManagedInbound, name string, now time.Time) bool {
	m := s.st.Users[device(name)]
	g := m.Graces[in.InboundTag]
	if in.Listener() {
		g = m.Listeners[in.InboundTag][in.Route(name)]
	} else if g == nil {
		g = m.Previous
	}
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
				if in.Ingress && (e.Tag == "" || e.Tag == in.InboundTag) {
					n += s.trk.closeBefore(ctx, v.API, in.Tags(), e.Credential, e.Route, e.Before)
				}
			}
			if n > 0 {
				s.Log.Info("closed connections opened with a device's previous key", "credential", e.Credential, "route", e.Route, "connections", n)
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
