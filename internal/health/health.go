// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package health runs the route checks the control plane gives an Agent:
// one per segment that leaves this Host, and one through each route that
// enters here. They run on the Agent's own clock, also while the control
// plane is unreachable, and the set of checks survives a restart, so the
// latest results and their counts are there when the control plane comes
// back. The counts themselves start again after a restart.
package health

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/probe"
)

// Default intervals, used when the control plane sends 0.
const (
	HopEvery  = 30 * time.Second
	PathEvery = 60 * time.Second
	UDPEvery  = 5 * time.Minute
	// at most this many checks of one round run at once
	parallel = 8
)

// File is where the checks are kept, in the state directory. It holds the
// probe inbounds' and Nodes' passwords, so only root reads it.
const File = "route-health.pb"

// Runner runs the checks and reports their results.
type Runner struct {
	StateDir string
	Source   string // the Host's source address, or ""
	CA       *x509.Certificate
	Log      *slog.Logger
	// Report sends results to the control plane. An error means they were
	// not sent: the latest result of every check is sent again with the
	// next set from the control plane, which it sends on every connect,
	// and the probe bytes of every result not sent go with the check's
	// next result that is.
	Report func(*agentv1.RouteHealthReport) error
	// Now is time.Now; tests replace it.
	Now func() time.Time

	// The functions that run a check; tests replace them.
	hop  func(ctx context.Context, h probe.Hop, source string) (time.Duration, error)
	path func(ctx context.Context, p *agentv1.PathProbe) pathResult
	udp  func(ctx context.Context, p *agentv1.PathProbe) pathResult

	mu     sync.Mutex
	cfg    *agentv1.RouteHealth
	latest map[string]*agentv1.RouteCheckResult // by check ID and kind
	// unsent holds, by check ID and kind, the probe bytes of results not
	// sent yet: a send carries them and clears them, and a failed send
	// puts them back. They are kept in memory only, so an Agent that
	// restarts before it reconnects loses them.
	unsent  map[string]uint64
	changed chan struct{} // closed and replaced when cfg changes
}

type pathResult struct {
	result   agentv1.Result
	code     string
	detail   string
	latency  time.Duration
	observed string
	bytes    uint64
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) init() {
	if r.latest == nil {
		r.latest = map[string]*agentv1.RouteCheckResult{}
		r.unsent = map[string]uint64{}
		r.changed = make(chan struct{})
	}
	if r.hop == nil {
		r.hop = probe.CheckHop
	}
	if r.path == nil {
		r.path = r.checkPath
	}
	if r.udp == nil {
		r.udp = r.checkUDP
	}
}

// Load reads the checks kept from the last run. A missing file is no
// checks.
func (r *Runner) Load() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.init()
	raw, err := os.ReadFile(filepath.Join(r.StateDir, File))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	cfg := &agentv1.RouteHealth{}
	if err := proto.Unmarshal(raw, cfg); err != nil {
		return fmt.Errorf("%s: %w", File, err)
	}
	r.cfg = cfg
	return nil
}

// Set replaces the checks, keeps them for the next run and reports the
// latest result of every check that stays.
func (r *Runner) Set(cfg *agentv1.RouteHealth) error {
	raw, err := proto.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(r.StateDir, File), raw); err != nil {
		return err
	}
	r.mu.Lock()
	r.init()
	r.cfg = proto.Clone(cfg).(*agentv1.RouteHealth)
	keep := map[string]bool{}
	for _, h := range cfg.Hops {
		keep[key(h.CheckId, "hop")] = true
	}
	for _, p := range cfg.Paths {
		keep[key(p.CheckId, "path")] = true
		if p.UdpEchoAddress != "" {
			keep[key(p.CheckId, "path_udp")] = true
		}
	}
	var report []*agentv1.RouteCheckResult
	for k, res := range r.latest {
		if !keep[k] {
			delete(r.latest, k)
			delete(r.unsent, k)
			continue
		}
		report = append(report, proto.Clone(res).(*agentv1.RouteCheckResult))
	}
	close(r.changed)
	r.changed = make(chan struct{})
	r.mu.Unlock()
	r.Log.Info("route checks set", "hops", len(cfg.Hops), "paths", len(cfg.Paths))
	if len(report) > 0 {
		r.send(report)
	}
	return nil
}

func writeFile(p string, b []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func key(id, kind string) string { return kind + "/" + id }

func every(s uint32, def time.Duration) time.Duration {
	if s == 0 {
		return def
	}
	return time.Duration(s) * time.Second
}

// Run runs the checks until ctx ends. Each kind runs in rounds of its own;
// the first round of each starts at a random point of its interval, so
// Agents that start together spread out.
func (r *Runner) Run(ctx context.Context) {
	r.mu.Lock()
	r.init()
	r.mu.Unlock()
	var wg sync.WaitGroup
	for _, kind := range []string{"hop", "path", "path_udp"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.loop(ctx, kind)
		}()
	}
	wg.Wait()
}

func (r *Runner) interval(kind string) (time.Duration, int, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg := r.cfg
	if cfg == nil {
		return HopEvery, 0, r.changed
	}
	n := 0
	switch kind {
	case "hop":
		return every(cfg.HopIntervalSeconds, HopEvery), len(cfg.Hops), r.changed
	case "path":
		return every(cfg.PathIntervalSeconds, PathEvery), len(cfg.Paths), r.changed
	}
	for _, p := range cfg.Paths {
		if p.UdpEchoAddress != "" {
			n++
		}
	}
	return every(cfg.UdpIntervalSeconds, UDPEvery), n, r.changed
}

func (r *Runner) loop(ctx context.Context, kind string) {
	first := true
	for ctx.Err() == nil {
		d, n, changed := r.interval(kind)
		if n == 0 {
			select {
			case <-ctx.Done():
				return
			case <-changed:
				first = true
				continue
			}
		}
		wait := d
		if first {
			wait = time.Duration(rand.Int64N(int64(d)))
			first = false
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-changed:
			// New checks: start them within one interval, not after the old
			// round's wait.
			t.Stop()
			first = true
			continue
		case <-t.C:
		}
		r.Round(ctx, kind)
	}
}

// Round runs every check of one kind once and reports the results.
func (r *Runner) Round(ctx context.Context, kind string) {
	r.mu.Lock()
	r.init()
	cfg := r.cfg
	r.mu.Unlock()
	if cfg == nil {
		return
	}
	var jobs []func() *agentv1.RouteCheckResult
	switch kind {
	case "hop":
		for _, h := range cfg.Hops {
			jobs = append(jobs, func() *agentv1.RouteCheckResult { return r.runHop(ctx, h) })
		}
	case "path":
		for _, p := range cfg.Paths {
			jobs = append(jobs, func() *agentv1.RouteCheckResult { return r.runPath(ctx, p, "path", r.path) })
		}
	case "path_udp":
		for _, p := range cfg.Paths {
			if p.UdpEchoAddress != "" {
				jobs = append(jobs, func() *agentv1.RouteCheckResult { return r.runPath(ctx, p, "path_udp", r.udp) })
			}
		}
	}
	if len(jobs) == 0 {
		return
	}
	out := make([]*agentv1.RouteCheckResult, len(jobs))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = j()
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}
	var report []*agentv1.RouteCheckResult
	r.mu.Lock()
	stale := r.cfg != cfg
	for _, res := range out {
		if stale && !r.stillChecked(res) {
			continue // the check was dropped while it ran
		}
		r.count(res)
		r.unsent[key(res.CheckId, res.Kind)] += res.ProbeBytes
		report = append(report, proto.Clone(res).(*agentv1.RouteCheckResult))
	}
	r.mu.Unlock()
	r.send(report)
}

// stillChecked reports whether the current set still has res's check.
// Callers hold mu.
func (r *Runner) stillChecked(res *agentv1.RouteCheckResult) bool {
	if r.cfg == nil {
		return false
	}
	for _, h := range r.cfg.Hops {
		if res.Kind == "hop" && h.CheckId == res.CheckId {
			return true
		}
	}
	for _, p := range r.cfg.Paths {
		if res.Kind != "hop" && p.CheckId == res.CheckId {
			return true
		}
	}
	return false
}

// count carries the consecutive counts over from the check's last result:
// a success or failure adds to its own count and clears the other, and an
// inconclusive result leaves both. Callers hold mu.
func (r *Runner) count(res *agentv1.RouteCheckResult) {
	k := key(res.CheckId, res.Kind)
	prev := r.latest[k]
	var fails, oks uint32
	if prev != nil {
		fails, oks = prev.ConsecutiveFailures, prev.ConsecutiveSuccesses
	}
	switch res.Result {
	case agentv1.Result_RESULT_OK:
		oks, fails = oks+1, 0
	case agentv1.Result_RESULT_FAILED:
		fails, oks = fails+1, 0
	}
	res.ConsecutiveFailures, res.ConsecutiveSuccesses = fails, oks
	r.latest[k] = res
}

// send sends results, each with the probe bytes its check has not sent
// yet, its own round's included. The bytes leave unsent when the send
// starts, so that a send running at the same time does not carry them too,
// and go back if it fails.
func (r *Runner) send(results []*agentv1.RouteCheckResult) {
	if len(results) == 0 || r.Report == nil {
		return
	}
	r.mu.Lock()
	for _, res := range results {
		k := key(res.CheckId, res.Kind)
		res.ProbeBytes = r.unsent[k]
		delete(r.unsent, k)
	}
	r.mu.Unlock()
	err := r.Report(&agentv1.RouteHealthReport{Results: results})
	if err == nil {
		return
	}
	r.mu.Lock()
	for _, res := range results {
		if res.ProbeBytes > 0 && r.stillChecked(res) {
			r.unsent[key(res.CheckId, res.Kind)] += res.ProbeBytes
		}
	}
	r.mu.Unlock()
	r.Log.Debug("route check results not sent; the latest go with the next set of checks", "err", err)
}

func (r *Runner) runHop(ctx context.Context, h *agentv1.HopCheck) *agentv1.RouteCheckResult {
	res := &agentv1.RouteCheckResult{CheckId: h.CheckId, RouteInstanceId: h.RouteInstanceId, Kind: "hop", SegmentIndex: h.SegmentIndex}
	took, err := r.hop(ctx, probe.Hop{Kind: h.Kind, Address: h.Address, ServerName: h.ServerName, ALPN: h.Alpn,
		SPKISHA256: h.SpkiSha256, ObfsPassword: h.ObfsPassword, Username: h.Username, Password: h.Password, ConnectTarget: h.ConnectTarget}, r.Source)
	res.CheckedAt = timestamppb.New(r.now())
	if err != nil {
		res.Result, res.ErrorCode, res.ErrorDetail = agentv1.Result_RESULT_FAILED, code(err), err.Error()
		return res
	}
	res.Result, res.LatencyMs = agentv1.Result_RESULT_OK, took.Milliseconds()
	return res
}

func (r *Runner) runPath(ctx context.Context, p *agentv1.PathProbe, kind string, check func(context.Context, *agentv1.PathProbe) pathResult) *agentv1.RouteCheckResult {
	pr := check(ctx, p)
	return &agentv1.RouteCheckResult{CheckId: p.CheckId, RouteInstanceId: p.RouteInstanceId, Kind: kind,
		Result: pr.result, ErrorCode: pr.code, ErrorDetail: pr.detail, LatencyMs: pr.latency.Milliseconds(),
		ObservedEgressAddress: pr.observed, ProbeBytes: pr.bytes, CheckedAt: timestamppb.New(r.now())}
}

// checkPath fetches the echo endpoint through the route. When that fails
// and the echo endpoint does not answer the Host directly either, nothing
// shows the route is down: the result is inconclusive.
func (r *Runner) checkPath(ctx context.Context, p *agentv1.PathProbe) pathResult {
	start := time.Now()
	ip, moved, err := probe.EchoPath(ctx, p.SocksAddress, p.SocksUsername, p.SocksPassword, p.EchoUrl, r.CA)
	pr := pathResult{latency: time.Since(start), bytes: moved, observed: ip}
	switch {
	case err == nil && p.ExpectEgressAddress != "" && ip != p.ExpectEgressAddress:
		pr.result, pr.code = agentv1.Result_RESULT_FAILED, "egress_mismatch"
		pr.detail = fmt.Sprintf("egress is %s, expected %s", ip, p.ExpectEgressAddress)
	case err == nil:
		pr.result = agentv1.Result_RESULT_OK
	default:
		pr.result, pr.code, pr.detail = agentv1.Result_RESULT_FAILED, "path", err.Error()
		if _, derr := probe.EchoDirect(ctx, p.EchoUrl, r.CA, r.Source); derr != nil {
			pr.result, pr.code = agentv1.Result_RESULT_INCONCLUSIVE, "echo_unreachable"
			pr.detail = "the echo endpoint does not answer this Host directly either: " + derr.Error()
		}
	}
	return pr
}

// checkUDP sends a datagram through the route to the UDP echo endpoint.
func (r *Runner) checkUDP(ctx context.Context, p *agentv1.PathProbe) pathResult {
	start := time.Now()
	ip, moved, err := probe.UDPEchoVia(ctx, p.SocksAddress, p.SocksUsername, p.SocksPassword, p.UdpEchoAddress, p.UdpToken)
	pr := udpResult(p, ip, err)
	pr.latency, pr.bytes = time.Since(start), moved
	return pr
}

// udpResult judges the address the UDP echo saw. A Node can send UDP from
// another address than TCP, and the control plane then names it.
func udpResult(p *agentv1.PathProbe, ip string, err error) pathResult {
	want := p.ExpectEgressAddress
	if p.ExpectUdpEgressAddress != "" {
		want = p.ExpectUdpEgressAddress
	}
	switch {
	case err != nil:
		return pathResult{result: agentv1.Result_RESULT_FAILED, code: code(err), detail: err.Error(), observed: ip}
	case want != "" && ip != want:
		return pathResult{result: agentv1.Result_RESULT_FAILED, code: "egress_mismatch", observed: ip,
			detail: fmt.Sprintf("UDP leaves from %s, expected %s", ip, want)}
	}
	return pathResult{result: agentv1.Result_RESULT_OK, observed: ip}
}

func code(err error) string {
	var f *probe.Failure
	if errors.As(err, &f) {
		return f.Code
	}
	return "unreachable"
}

// Latest returns the latest result of every check, for tests and the
// status command.
func (r *Runner) Latest() []*agentv1.RouteCheckResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*agentv1.RouteCheckResult
	for _, v := range r.latest {
		out = append(out, proto.Clone(v).(*agentv1.RouteCheckResult))
	}
	return out
}
