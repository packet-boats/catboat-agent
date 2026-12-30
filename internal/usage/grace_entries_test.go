// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
)

// An entry is an ingress inbound of its own that the device "dev" has a
// credential on: derived for the inbound (Hysteria2, VLESS, Trojan) when ss is
// empty, else the Shadowsocks 2022 key of that size, which two inbounds with
// the same method share.
type entry struct{ tag, ss string }

func (e entry) managed() singbox.ManagedInbound {
	return singbox.ManagedInbound{InboundTag: e.tag, RouteInstanceID: "r-" + e.tag, Ingress: true}
}

// credential is the device's with its nth key, as the control plane sends it:
// an inbound gets the one derived for it alone, or the Shadowsocks 2022 key.
func (e entry) credential(nth int) (map[string]string, string) {
	if e.ss != "" {
		return nil, fmt.Sprintf("psk%s-%d", e.ss, nth)
	}
	return map[string]string{e.tag: fmt.Sprintf("%s-%d", e.tag, nth)}, ""
}

// previous is the device's key before its nth, which works until then.
func (e entry) previous(nth int, until time.Time) *agentv1.PreviousKey {
	p := &agentv1.PreviousKey{Until: timestamppb.New(until)}
	p.InboundCredentials, p.UserPsk = e.credential(nth - 1)
	return p
}

// inbound is the entry's user set once the device has its nth key, with the
// key before it until then, or without one when until is zero.
func (e entry) inbound(nth int, until time.Time) *agentv1.ManagedInbound {
	u := &agentv1.ManagedUser{Name: "dev"}
	u.InboundCredentials, u.UserPsk = e.credential(nth)
	if !until.IsZero() {
		u.Previous = e.previous(nth, until)
	}
	return &agentv1.ManagedInbound{InboundTag: e.tag, RouteInstanceId: "r-" + e.tag, Ingress: true, Users: []*agentv1.ManagedUser{u}}
}

func userSet(es []entry, nth int, until time.Time) []*agentv1.ManagedInbound {
	var out []*agentv1.ManagedInbound
	for _, e := range es {
		out = append(out, e.inbound(nth, until))
	}
	return out
}

// entries is a service with a running engine that has the entries.
type entries struct {
	*testing.T
	s      *Service
	e      *fakeEngine
	es     []entry
	closed chan string
}

func newEntries(t *testing.T, es ...entry) *entries {
	s, e := newService(t)
	x := &entries{T: t, s: s, e: e, es: es, closed: make(chan string, 64)}
	x.engine(es)
	return x
}

// engine makes the entries the engine's.
func (x *entries) engine(es []entry) {
	x.Helper()
	rel := &singbox.Release{}
	for _, e := range es {
		rel.ManagedInbounds = append(rel.ManagedInbounds, e.managed())
	}
	x.e.view = singbox.View{Release: rel, HasAPI: true, API: singbox.API{Port: fakeAPI(x.T, x.closed), Secret: "s"}}
	tr := x.s.trk
	tr.restart(singbox.View{})
	tr.conns, tr.api = map[string]*conn{}, x.e.view.API
	tr.routes, tr.ingress = inboundRoutes(rel)
	tr.subscribed = time.Now().Add(-time.Minute)
}

// open is a connection the device's own engine user opened, an hour before
// the test or now.
func (x *entries) open(id string, e entry, created time.Time) {
	x.s.trk.event(singbox.ConnEvent{Type: 0, ID: id, Conn: &singbox.ConnInfo{ID: id, Inbound: e.tag, User: "dev",
		Source: "198.51.100.1:5000", CreatedAt: created.UnixMilli()}})
}

// works checks on which of the entries the key before the device's nth
// works, beside the new one.
func (x *entries) works(when string, nth int, want ...entry) {
	x.Helper()
	for _, e := range x.es {
		old := PreviousName("dev", e.previous(nth, time.Now()))
		got := names(allowed(x.s, e.managed(), map[string]string{"dev": "new", old: "old"}))
		w := []string{"dev"}
		if slices.Contains(want, e) {
			w = append(w, old)
		}
		if !slices.Equal(got, w) {
			x.Errorf("%s: %s has the users %v, want %v", when, e.tag, got, w)
		}
	}
}

// closes runs an enforcement and checks which connections it closes.
func (x *entries) closes(when string, want ...string) {
	x.Helper()
	x.s.enforce(context.Background())
	var got []string
	for {
		select {
		case id := <-x.closed:
			got = append(got, id)
			x.s.trk.event(singbox.ConnEvent{Type: 2, ID: id, Conn: &singbox.ConnInfo{ID: id}})
			continue
		case <-time.After(100 * time.Millisecond):
		}
		break
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		x.Errorf("%s: closed the connections %v, want %v", when, got, want)
	}
}

var (
	hy2     = entry{tag: "hy2"}
	vless   = entry{tag: "vless"}
	ss      = entry{tag: "ss", ss: "128"}
	ssToo   = entry{tag: "ss-too", ss: "128"}
	ss256   = entry{tag: "ss-256", ss: "256"}
	several = map[string][]entry{
		"Hysteria2 alone":              {hy2},
		"Shadowsocks 2022 alone":       {ss},
		"Hysteria2 and VLESS":          {hy2, vless},
		"Shadowsocks 2022, Hysteria2":  {ss, hy2},
		"Hysteria2, Shadowsocks 2022":  {hy2, ss},
		"two Shadowsocks 2022":         {ss, ssToo},
		"Shadowsocks 2022, two sizes":  {ss, ss256},
		"two Shadowsocks 2022, VLESS":  {ss, vless, ssToo},
		"Hysteria2, VLESS and SS 2022": {hy2, vless, ss256},
	}
)

// After a routine rotation a device's previous key works on every entry it
// has at the Host until the grace runs out, however often the user set is
// sent, and nothing is closed before. Then it ends on every entry.
func TestGraceOnEachEntry(t *testing.T) {
	t.Parallel()
	for name, es := range several {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newEntries(t, es...)
			start := time.Now()
			var opened []string
			for _, e := range es {
				x.open("old-"+e.tag, e, start.Add(-time.Hour))
				opened = append(opened, "old-"+e.tag)
			}
			until := start.Add(3 * time.Second)
			since := map[string]time.Time{}
			for i := range 4 {
				x.s.SetUsers(userSet(es, 2, until))
				for _, e := range es {
					g := x.s.st.Users["dev"].Graces[e.tag]
					if g == nil || !g.Until.Equal(until) || i > 0 && !g.Since.Equal(since[e.tag]) {
						t.Fatalf("user set %d: %s has the grace %+v", i+1, e.tag, g)
					}
					since[e.tag] = g.Since
				}
				x.works(fmt.Sprintf("user set %d", i+1), 2, es...)
				x.closes(fmt.Sprintf("user set %d", i+1))
			}
			for _, e := range es {
				x.open("new-"+e.tag, e, time.Now())
			}

			// Restarted: every grace is persisted.
			s2 := &Service{StateDir: x.s.StateDir, Log: x.s.Log, Audit: x.s.Audit}
			if err := s2.Open(&fakeEngine{}); err != nil {
				t.Fatal(err)
			}
			(&entries{T: t, s: s2, es: es}).works("after a restart", 2, es...)

			// They run out by the Agent's clock, without a user set.
			time.Sleep(time.Until(until) + 10*time.Millisecond)
			resyncs := x.e.resyncs
			x.works("ran out", 2)
			x.closes("ran out", opened...)
			if n := x.e.resyncs - resyncs; n != 1 {
				t.Errorf("resynced %d times when the grace ran out", n)
			}
			// The control plane may give the old key once more, by its clock.
			x.s.SetUsers(userSet(es, 2, until))
			x.works("given again", 2)
			x.closes("given again")
		})
	}
}

// A user set that names some of the entries leaves the graces of the others
// alone, and those run out by themselves.
func TestGraceOnEntriesNotNamed(t *testing.T) {
	t.Parallel()
	es := []entry{hy2, vless, ss}
	x := newEntries(t, es...)
	for _, e := range es {
		x.open("old-"+e.tag, e, time.Now().Add(-time.Hour))
	}
	until := time.Now().Add(3 * time.Second)
	x.s.SetUsers(userSet(es, 2, until))
	x.s.SetUsers(userSet([]entry{vless}, 2, until))
	x.works("vless named", 2, es...)
	x.closes("vless named")
	x.s.SetUsers(userSet([]entry{vless}, 2, time.Time{}))
	x.works("no old key on vless", 2, hy2, ss)
	x.closes("no old key on vless", "old-vless")
	time.Sleep(time.Until(until) + 10*time.Millisecond)
	x.works("ran out", 2)
	x.closes("ran out", "old-hy2", "old-ss")
}

// An entry removed from the Host during the grace takes nothing from the
// others. Back before the grace runs out, it takes the old key again.
func TestGraceEntryRemoved(t *testing.T) {
	t.Parallel()
	es := []entry{hy2, vless}
	x := newEntries(t, es...)
	until := time.Now().Add(3 * time.Second)
	x.s.SetUsers(userSet(es, 2, until))
	x.engine([]entry{hy2})
	x.open("old-hy2", hy2, time.Now().Add(-time.Hour))
	for range 2 {
		x.s.SetUsers(userSet([]entry{hy2}, 2, until))
		x.works("vless removed", 2, hy2, vless)
		x.closes("vless removed")
	}
	x.engine(es)
	x.open("old-hy2", hy2, time.Now().Add(-time.Hour))
	x.s.SetUsers(userSet(es, 2, until))
	x.works("vless back", 2, es...)
	x.closes("vless back")

	x.engine([]entry{hy2})
	x.open("old-hy2", hy2, time.Now().Add(-time.Hour))
	x.s.SetUsers(userSet([]entry{hy2}, 2, until))
	time.Sleep(time.Until(until) + 10*time.Millisecond)
	x.closes("ran out", "old-hy2")
	x.works("ran out", 2)
	if n := len(x.s.st.Ending); n != 0 {
		t.Errorf("%d graces still ending", n)
	}
	// The next key's grace starts afresh on both.
	x.engine(es)
	x.s.SetUsers(userSet(es, 3, time.Now().Add(time.Hour)))
	x.works("rotated again", 3, es...)
	x.works("rotated again", 2)
}

// A second rotation during the grace ends the first old key on every entry
// at once, and gives the second one a grace of its own on each.
func TestGraceRotatedAgain(t *testing.T) {
	t.Parallel()
	for name, es := range several {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newEntries(t, es...)
			var opened []string
			for _, e := range es {
				x.open("first-"+e.tag, e, time.Now().Add(-time.Hour))
				opened = append(opened, "first-"+e.tag)
			}
			x.s.SetUsers(userSet(es, 2, time.Now().Add(time.Hour)))
			time.Sleep(5 * time.Millisecond)
			for i := range 2 {
				x.s.SetUsers(userSet(es, 3, time.Now().Add(2*time.Hour)))
				x.works("the second old key", 3, es...)
				x.works("the first old key", 2)
				if i == 0 {
					x.closes("rotated again", opened...)
				} else {
					x.closes("given again")
				}
			}
		})
	}
}

// A key replaced after a leak has no grace, and ends the one of an earlier
// rotation: the control plane leaves the device out of a first user set, and
// gives it the new key alone in a second one.
func TestGraceEndsWithLeak(t *testing.T) {
	t.Parallel()
	for name, es := range several {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newEntries(t, es...)
			var opened []string
			for _, e := range es {
				x.open("old-"+e.tag, e, time.Now().Add(-time.Hour))
				opened = append(opened, "old-"+e.tag)
			}
			x.s.SetUsers(userSet(es, 2, time.Now().Add(time.Hour)))
			first := userSet(es, 3, time.Time{})
			for _, in := range first {
				in.Users = nil
			}
			x.s.SetUsers(first)
			x.s.SetUsers(userSet(es, 3, time.Time{}))
			x.works("leaked", 3)
			x.works("leaked", 2)
			x.closes("leaked", opened...)
			for _, e := range es {
				if g := x.s.st.Users["dev"].Graces[e.tag]; g != nil {
					t.Errorf("%s: grace %+v", e.tag, g)
				}
			}
		})
	}
}

// olderState is what Agents 1.0.2 and 1.1.0-beta.1 save for a device in the
// grace of a rotation: one previous key per device. With more than one entry
// it is the last one's, and the others' ended when it was recorded, which
// ending still lists until their connections are closed.
func olderState(x *entries, last entry, nth int, since, until time.Time, ending bool) {
	x.Helper()
	end := ""
	if ending {
		end = fmt.Sprintf(`, "ending": [{"credential": "dev", "before": %q}]`, since.Format(time.RFC3339Nano))
	}
	st := fmt.Sprintf(`{"generations": {}, "sources": {}, "queue": null, "next_batch": 0,
		"policy": {"timezone": "UTC", "anchor": 0, "policy_rev": 0, "factors": null},
		"users": {"dev": {"max_ips": 2, "previous": {"name": %q, "since": %q, "until": %q}}}, "used": {}, "audited": {}%s}`,
		PreviousName("dev", last.previous(nth, until)), since.Format(time.RFC3339Nano), until.Format(time.RFC3339Nano), end)
	if err := os.WriteFile(x.s.path(), []byte(st), 0o600); err != nil {
		x.Fatal(err)
	}
	view := x.e.view
	x.s = &Service{StateDir: x.s.StateDir, Log: x.s.Log, Audit: x.s.Audit}
	if err := x.s.Open(x.e); err != nil {
		x.Fatal(err)
	}
	x.engine(x.es)
	x.e.view.Release = view.Release
}

// After an update from an Agent that kept one grace per device, the grace it
// still had goes on with its start on the entry it was for, also before the
// next user set, and the ones it ended too early start again with that set.
func TestGraceFromOlderAgent(t *testing.T) {
	t.Parallel()
	for name, es := range several {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newEntries(t, es...)
			last := es[len(es)-1]
			var kept []entry // entries whose previous key has the last one's name
			for _, e := range es {
				if PreviousName("dev", e.previous(2, time.Now())) == PreviousName("dev", last.previous(2, time.Now())) {
					kept = append(kept, e)
				}
			}
			since, until := time.Now().Add(-time.Hour), time.Now().Add(3*time.Second)
			olderState(x, last, 2, since, until, false)
			x.works("before a user set", 2, kept...)
			for range 2 {
				x.s.SetUsers(userSet(es, 2, until))
				x.works("after a user set", 2, es...)
				x.closes("after a user set")
			}
			m := x.s.st.Users["dev"]
			if m.Previous != nil {
				t.Errorf("the older Agent's grace is still there: %+v", m.Previous)
			}
			for _, e := range es {
				if g := m.Graces[e.tag]; g == nil || g.Since.Equal(since) != slices.Contains(kept, e) {
					t.Errorf("%s: grace %+v", e.tag, g)
				}
			}
			time.Sleep(time.Until(until) + 10*time.Millisecond)
			x.closes("ran out")
			x.works("ran out", 2)
		})
	}
}

func TestGraceFromOlderAgentEnds(t *testing.T) {
	t.Parallel()
	es := []entry{hy2, vless}
	since, hour := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)

	t.Run("ran out while the Agent was stopped", func(t *testing.T) {
		t.Parallel()
		x := newEntries(t, es...)
		olderState(x, vless, 2, since, time.Now().Add(-time.Second), false)
		x.open("old", vless, since.Add(-time.Hour))
		x.works("ran out", 2)
		x.closes("ran out", "old")
		x.closes("again")
	})
	t.Run("connections of a grace that ended too early", func(t *testing.T) {
		t.Parallel()
		// The older Agent had not closed them yet. The old key works
		// again after the user set, so they can come back.
		x := newEntries(t, es...)
		olderState(x, vless, 2, since, hour, true)
		x.open("old-hy2", hy2, since.Add(-time.Hour))
		x.open("since-hy2", hy2, since.Add(time.Minute))
		x.closes("ending", "old-hy2")
		x.s.SetUsers(userSet(es, 2, hour))
		x.works("after a user set", 2, es...)
		x.closes("after a user set")
	})
	t.Run("a user set without a previous key", func(t *testing.T) {
		t.Parallel()
		x := newEntries(t, es...)
		olderState(x, vless, 2, since, hour, false)
		x.open("old-hy2", hy2, since.Add(-time.Hour))
		x.open("old-vless", vless, since.Add(-time.Hour))
		x.s.SetUsers(userSet(es, 3, time.Time{}))
		x.works("no previous key", 2)
		x.closes("no previous key", "old-hy2", "old-vless")
		if m := x.s.st.Users["dev"]; m.Previous != nil {
			t.Errorf("the older Agent's grace is still there: %+v", m.Previous)
		}
	})
	t.Run("a user set for another entry", func(t *testing.T) {
		t.Parallel()
		x := newEntries(t, es...)
		until := time.Now().Add(2 * time.Second)
		olderState(x, vless, 2, since, until, false)
		x.s.SetUsers(userSet([]entry{hy2}, 2, until))
		x.works("hy2 named", 2, es...)
		x.closes("hy2 named")
		time.Sleep(time.Until(until) + 10*time.Millisecond)
		x.closes("ran out")
		x.works("ran out", 2)
	})
	t.Run("rotated while the Agent was stopped", func(t *testing.T) {
		t.Parallel()
		x := newEntries(t, es...)
		olderState(x, vless, 2, since, hour, false)
		x.s.SetUsers(userSet(es, 3, hour))
		x.works("the second old key", 3, es...)
	})
}

// A shared listener's graces and those of an entry of its own don't touch
// each other, and either can end first.
func TestGraceBesideListener(t *testing.T) {
	t.Parallel()
	x := newEntries(t, hy2, vless)
	until := time.Now().Add(3 * time.Second)
	hour := time.Now().Add(time.Hour)
	shared := func(until time.Time) *agentv1.ManagedInbound {
		u := &agentv1.ManagedUser{Name: "dev", ListenerUsers: []*agentv1.ListenerUser{{ListenerTag: "listener-1", RouteInstanceId: "r1", Credential: "new-r1"}}}
		if !until.IsZero() {
			u.Previous = &agentv1.PreviousKey{Until: timestamppb.New(until), ListenerUsers: []*agentv1.ListenerUser{
				{ListenerTag: "listener-1", RouteInstanceId: "r1", Credential: "old-r1", Until: timestamppb.New(until)}}}
		}
		return &agentv1.ManagedInbound{InboundTag: "listener-1", Ingress: true, ListenerRoutes: listener.Routes, Users: []*agentv1.ManagedUser{u}}
	}
	old := PreviousListenerName("dev", &agentv1.ListenerUser{ListenerTag: "listener-1", RouteInstanceId: "r1", Credential: "old-r1"})
	sharedWorks := func(when string, want bool) {
		t.Helper()
		got := names(allowed(x.s, listener, map[string]string{"dev@r1": "new-r1", old: "old-r1"}))
		if slices.Contains(got, old) != want || !slices.Contains(got, "dev@r1") {
			t.Errorf("%s: the listener has the users %v", when, got)
		}
	}
	for i := range 2 {
		when := fmt.Sprintf("user set %d", i+1)
		x.s.SetUsers([]*agentv1.ManagedInbound{hy2.inbound(2, until), shared(hour), vless.inbound(2, until)})
		x.works(when, 2, hy2, vless)
		sharedWorks(when, true)
		x.closes(when)
	}
	// The entries' run out first.
	time.Sleep(time.Until(until) + 10*time.Millisecond)
	x.closes("the entries' ran out")
	x.works("the entries' ran out", 2)
	sharedWorks("the entries' ran out", true)
	// The next rotation, and the listener's ends first.
	x.s.SetUsers([]*agentv1.ManagedInbound{hy2.inbound(3, hour), shared(time.Time{}), vless.inbound(3, hour)})
	x.works("the listener's ended", 3, hy2, vless)
	sharedWorks("the listener's ended", false)
	if m := x.s.st.Users["dev"]; len(m.Graces) != 2 || strings.Contains(m.Graces["hy2"].Name, "@") {
		t.Errorf("graces %+v", m.Graces)
	}
}
