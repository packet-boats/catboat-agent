// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/packet-boats/catboat-agent/internal/clock"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
)

// tracker follows the API Service connection stream of the running engine.
// It is used for enforcement only: closing a removed user's connections,
// per-second budget counting and max_ips_per_device.
// Billing always comes from SSM.
type tracker struct {
	svc *Service

	mu      sync.Mutex
	parent  context.Context
	cancel  context.CancelFunc
	api     singbox.API
	conns   map[string]*conn
	routes  map[string]string // inbound tag -> route instance
	ingress map[string]bool
	audited map[string]time.Time // credential|source -> last audit
	// guards are the loopback inbounds that carry REALITY fallback
	// connections, by tag; fallback collects their closings per route
	// until they are audited.
	guards   map[string]singbox.FallbackGuard
	fallback map[string]*fallbackClosings
	// subscribed is when the connection stream was last subscribed to.
	subscribed time.Time
}

// fallbackClosings are a route's fallback connections closed since its
// last audit event.
type fallbackClosings struct {
	inbound     string
	limit       uint64
	connections int
	bytes       int64
	last        time.Time // of the last audit event
	pending     bool      // an audit event is scheduled
}

// fallbackAuditEvery is the least time between two audit events about one
// route's fallback connections; closings in between are counted into the
// next.
var fallbackAuditEvery = time.Minute

type conn struct {
	info singbox.ConnInfo
	addr netip.Addr // the source address, IPv4-mapped ones as IPv4
	seen time.Time
	// counted is the connection's total that budgets already saw: its
	// total when it was listed, plus every update since. at is when that
	// was.
	counted int64
	at      time.Time
	closing bool // a fallback connection over its limit, being closed
}

func (t *tracker) run(ctx context.Context) {
	t.mu.Lock()
	t.parent = ctx
	t.mu.Unlock()
	<-ctx.Done()
}

// restart follows a newly started engine.
func (t *tracker) restart(v singbox.View) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cancel != nil {
		t.cancel()
		t.cancel = nil
	}
	t.conns = map[string]*conn{}
	t.routes = map[string]string{}
	t.ingress = map[string]bool{}
	t.guards = map[string]singbox.FallbackGuard{}
	if t.audited == nil {
		t.audited = map[string]time.Time{}
	}
	if t.fallback == nil {
		t.fallback = map[string]*fallbackClosings{}
	}
	if v.Release == nil || !v.HasAPI {
		return
	}
	t.routes, t.ingress = inboundRoutes(v.Release)
	for _, g := range v.Release.FallbackGuards {
		t.guards[g.InboundTag] = g
	}
	parent := t.parent
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	t.cancel, t.api = cancel, v.API
	go t.follow(ctx, v.API)
}

// inboundRoutes maps the inbound tags connections carry to their route
// instances, and says which are ingress inbounds. A shared listener's
// connections take their route's tag once the user has logged in.
func inboundRoutes(rel *singbox.Release) (routes map[string]string, ingress map[string]bool) {
	routes, ingress = map[string]string{}, map[string]bool{}
	for _, in := range rel.ManagedInbounds {
		routes[in.InboundTag] = in.RouteInstanceID
		ingress[in.InboundTag] = in.Ingress
		for route, tag := range in.Routes {
			routes[tag] = route
			ingress[tag] = in.Ingress
		}
	}
	return routes, ingress
}

func (t *tracker) follow(ctx context.Context, api singbox.API) {
	for ctx.Err() == nil {
		t.mu.Lock()
		t.subscribed = time.Now()
		t.mu.Unlock()
		err := api.SubscribeConnections(ctx, time.Second, t.event, t.reset)
		if ctx.Err() != nil {
			return
		}
		t.svc.Log.Debug("connection stream ended; resubscribing", "err", err)
		t.reset()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (t *tracker) reset() {
	t.mu.Lock()
	t.conns = map[string]*conn{}
	t.subscribed = time.Now() // the listing that follows was counted
	t.mu.Unlock()
}

// sourceKey is the source a connection counts as for max_ips_per_device:
// its IPv4 address, or its IPv6 address's prefix of the given length (64
// when 0), so a device's privacy addresses count once.
func sourceKey(c *conn, prefix uint32) string {
	a := c.addr
	if !a.IsValid() {
		return c.info.Source
	}
	if a.Is6() {
		if prefix == 0 || prefix > 128 {
			prefix = 64
		}
		p, _ := a.Prefix(int(prefix))
		return p.String()
	}
	return a.String()
}

// sourceAddr is a connection's source address without its port, IPv4
// mapped addresses as IPv4.
func sourceAddr(addr string) netip.Addr {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return netip.Addr{}
		}
		return a.Unmap()
	}
	return ap.Addr().Unmap()
}

func (t *tracker) event(ev singbox.ConnEvent) {
	switch ev.Type {
	case 0: // new
		if ev.Conn == nil {
			return
		}
		t.mu.Lock()
		if _, dup := t.conns[ev.ID]; dup {
			t.mu.Unlock()
			return
		}
		now := time.Now()
		c := &conn{info: *ev.Conn, addr: sourceAddr(ev.Conn.Source), seen: now,
			counted: ev.Conn.UplinkTotal + ev.Conn.DownlinkTotal, at: now}
		t.conns[ev.ID] = c
		check := t.ingress[c.info.Inbound] && c.info.User != ""
		fresh := t.subscribed.Add(-2 * time.Second).UnixMilli()
		t.guardLocked(ev.ID, c)
		t.mu.Unlock()
		if check {
			dev := device(c.info.User)
			// A connection listed again after the stream restarted was
			// counted when it opened.
			if c.info.CreatedAt == 0 || c.info.CreatedAt >= fresh {
				t.svc.Sources.Opened(dev, c.addr, clock.Now())
			}
			t.checkSources(dev)
		}
	case 1: // update
		now := time.Now()
		t.mu.Lock()
		c := t.conns[ev.ID]
		var user, route string
		var from time.Time
		var addr netip.Addr
		if c != nil && t.ingress[c.info.Inbound] {
			user, route, from, addr = device(c.info.User), t.routes[c.info.Inbound], c.at, c.addr
			c.counted += ev.UpDelta + ev.DownDelta
			c.at = now
		} else if c != nil {
			c.counted += ev.UpDelta + ev.DownDelta
			t.guardLocked(ev.ID, c)
		}
		t.mu.Unlock()
		if user != "" {
			t.svc.eventBytes(user, route, ev.UpDelta+ev.DownDelta, from, now)
			t.svc.Sources.Moved(user, addr, ev.UpDelta+ev.DownDelta, clock.Now())
		}
	case 2: // closed
		// A connection that ends between two updates would otherwise reach
		// the budget only with the next SSM reading, up to 10 s later; the
		// closing event carries its totals.
		now := time.Now()
		t.mu.Lock()
		c := t.conns[ev.ID]
		delete(t.conns, ev.ID)
		var user, route string
		var rest int64
		var from time.Time
		var addr netip.Addr
		if c != nil && ev.Conn != nil && t.ingress[c.info.Inbound] {
			user, route, from, addr = device(c.info.User), t.routes[c.info.Inbound], c.at, c.addr
			rest = ev.Conn.UplinkTotal + ev.Conn.DownlinkTotal - c.counted
		}
		t.mu.Unlock()
		if user != "" && rest > 0 {
			t.svc.eventBytes(user, route, rest, from, now)
			t.svc.Sources.Moved(user, addr, rest, clock.Now())
		}
	}
}

// guardLocked closes a REALITY fallback connection once it has moved more
// than its guard allows. The engine reports bytes once a second, so a fast
// connection can pass the limit by up to a second of its throughput first.
// t.mu is held.
func (t *tracker) guardLocked(id string, c *conn) {
	g, ok := t.guards[c.info.Inbound]
	if !ok || c.closing || g.MaxConnectionBytes == 0 || c.counted <= int64(g.MaxConnectionBytes) {
		return
	}
	c.closing = true
	api, bytes := t.api, c.counted
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := api.CloseConnection(ctx, id); err != nil {
			t.svc.Log.Warn("could not close a REALITY fallback connection over its limit", "connection", id, "err", err)
			return
		}
		t.svc.Log.Info("closed a REALITY fallback connection over its limit", "route_instance", g.RouteInstanceID, "bytes", bytes)
		t.fallbackClosed(g, bytes)
	}()
}

// fallbackClosed audits closed fallback connections, at most once a minute
// per route, with the count since the last event.
func (t *tracker) fallbackClosed(g singbox.FallbackGuard, bytes int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.fallback[g.RouteInstanceID]
	if f == nil {
		f = &fallbackClosings{}
		t.fallback[g.RouteInstanceID] = f
	}
	f.inbound, f.limit = g.InboundTag, g.MaxConnectionBytes
	f.connections++
	f.bytes += bytes
	if f.pending {
		return
	}
	f.pending = true
	wait := fallbackAuditEvery - time.Since(f.last)
	if wait < 0 {
		wait = 0
	}
	time.AfterFunc(wait, func() { t.auditFallback(g.RouteInstanceID) })
}

func (t *tracker) auditFallback(route string) {
	t.mu.Lock()
	f := t.fallback[route]
	payload := map[string]any{"inbound": f.inbound, "closed_connections": f.connections, "bytes": f.bytes,
		"max_connection_bytes": f.limit}
	f.connections, f.bytes, f.pending, f.last = 0, 0, false, time.Now()
	t.mu.Unlock()
	t.svc.Audit.Add("reality.fallback.closed", "route_instance", route, "succeeded", "fallback_limit", payload)
}

// checkSources keeps a device within max_ips_per_device on this Host, over
// its key and its previous key: the sources that appeared last are closed,
// and each closing is audited.
func (t *tracker) checkSources(user string) {
	limit, prefix := t.svc.maxIPs(user)
	if limit == 0 {
		return
	}
	t.mu.Lock()
	type srcInfo struct {
		key   string
		first int64
		ids   []string
	}
	by := map[string]*srcInfo{}
	for id, c := range t.conns {
		if device(c.info.User) != user || !t.ingress[c.info.Inbound] {
			continue
		}
		first := c.info.CreatedAt
		if first == 0 {
			first = c.seen.UnixMilli()
		}
		key := sourceKey(c, prefix)
		si := by[key]
		if si == nil {
			si = &srcInfo{key: key, first: first}
			by[key] = si
		}
		si.first = min(si.first, first)
		si.ids = append(si.ids, id)
	}
	api := t.api
	t.mu.Unlock()
	if len(by) <= int(limit) {
		return
	}
	var srcs []*srcInfo
	for _, si := range by {
		srcs = append(srcs, si)
	}
	sort.Slice(srcs, func(i, j int) bool { return srcs[i].first < srcs[j].first })
	for _, si := range srcs[limit:] {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		for _, id := range si.ids {
			if err := api.CloseConnection(ctx, id); err != nil {
				t.svc.Log.Warn("could not close a connection over max_ips_per_device", "connection", id, "err", err)
			}
		}
		cancel()
		t.mu.Lock()
		key := user + "|" + si.key
		last := t.audited[key]
		if time.Since(last) > time.Minute {
			t.audited[key] = time.Now()
		}
		t.mu.Unlock()
		if time.Since(last) > time.Minute {
			t.svc.Audit.Add("device.max_ips.exceeded", "credential", user, "succeeded", "max_ips_per_device",
				map[string]any{"limit": limit, "sources": len(by), "closed_source": si.key, "closed_connections": len(si.ids)})
		}
		t.svc.Log.Info("closed connections over max_ips_per_device", "credential", user, "source", si.key, "limit", limit)
	}
}

// closeUser closes every tracked connection of user on an inbound, by the
// tags its connections carry (singbox.ManagedInbound.Tags), and returns how
// many it closed. A second pass a moment later catches connections whose
// events had not arrived yet.
func (t *tracker) closeUser(ctx context.Context, api singbox.API, tags []string, user string) int {
	return t.closeMatching(ctx, api, tags, func(c *conn) bool { return c.info.User == user })
}

// closeDevice is closeUser for a device's key and its previous key, on every
// route.
func (t *tracker) closeDevice(ctx context.Context, api singbox.API, tags []string, cred string) int {
	return t.closeMatching(ctx, api, tags, func(c *conn) bool { return device(c.info.User) == cred })
}

// closeBefore closes the connections a device opened with its own engine
// user before a time: after a grace ended, the ones that came with a key
// older than the device's current one. On a shared listener route is the
// route whose grace ended; it is empty for the other inbounds.
func (t *tracker) closeBefore(ctx context.Context, api singbox.API, tags []string, cred, route string, before time.Time) int {
	own := cred
	if route != "" {
		own = singbox.ListenerUserName(cred, route)
	}
	return t.closeOnce(ctx, api, tags, func(c *conn) bool {
		first := c.info.CreatedAt
		if first == 0 {
			first = c.seen.UnixMilli()
		}
		return c.info.User == own && first < before.UnixMilli()
	})
}

// closeMatching closes the connections that match now, and in a second pass
// those that were open by now but whose events arrive late. Connections
// opened since stay: the user may have been added again.
func (t *tracker) closeMatching(ctx context.Context, api singbox.API, tags []string, all func(*conn) bool) int {
	now := time.Now().UnixMilli()
	match := func(c *conn) bool { return all(c) && c.info.CreatedAt <= now }
	n := t.closeOnce(ctx, api, tags, match)
	go func() {
		time.Sleep(1500 * time.Millisecond)
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		t.closeOnce(cctx, api, tags, match)
	}()
	return n
}

func (t *tracker) closeOnce(ctx context.Context, api singbox.API, tags []string, match func(*conn) bool) int {
	t.mu.Lock()
	var ids []string
	for id, c := range t.conns {
		if slices.Contains(tags, c.info.Inbound) && match(c) {
			ids = append(ids, id)
		}
	}
	t.mu.Unlock()
	for _, id := range ids {
		if err := api.CloseConnection(ctx, id); err != nil {
			t.svc.Log.Warn("could not close a connection", "connection", id, "err", err)
		}
	}
	return len(ids)
}

// maxIPs is a device's max_ips_per_device and the prefix length its IPv6
// sources count by.
func (s *Service) maxIPs(cred string) (limit, prefix uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.st.Users[cred]
	return m.MaxIPs, m.V6Prefix
}

// Close closes the open connections of the given devices on every ingress
// inbound, with their previous keys too, and the given connections, on
// request of the control plane.
func (s *Service) Close(ctx context.Context, creds, ids []string) (int, error) {
	n := 0
	err := s.engine.WithSSM(func(v singbox.View) error {
		if !v.HasAPI || v.Release == nil {
			return errors.New("the running engine has no API service")
		}
		for _, cred := range creds {
			for _, in := range v.Release.ManagedInbounds {
				if in.Ingress {
					n += s.trk.closeDevice(ctx, v.API, in.Tags(), cred)
				}
			}
		}
		for _, id := range ids {
			if err := v.API.CloseConnection(ctx, id); err == nil {
				n++
			}
		}
		return nil
	})
	return n, err
}

// open counts the connections the engine has open.
func (t *tracker) open() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.conns)
}
