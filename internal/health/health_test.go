// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package health

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/probe"
)

type recorder struct {
	mu      sync.Mutex
	reports []*agentv1.RouteHealthReport
	fail    bool
}

func (r *recorder) report(rep *agentv1.RouteHealthReport) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return errors.New("not connected")
	}
	r.reports = append(r.reports, rep)
	return nil
}

func (r *recorder) last() *agentv1.RouteHealthReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reports) == 0 {
		return nil
	}
	return r.reports[len(r.reports)-1]
}

func newRunner(t *testing.T, rec *recorder) *Runner {
	r := &Runner{StateDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Report: rec.report}
	r.init()
	return r
}

func byID(rep *agentv1.RouteHealthReport) map[string]*agentv1.RouteCheckResult {
	m := map[string]*agentv1.RouteCheckResult{}
	for _, r := range rep.GetResults() {
		m[r.Kind+"/"+r.CheckId] = r
	}
	return m
}

func TestCountsAndReports(t *testing.T) {
	rec := &recorder{}
	r := newRunner(t, rec)
	var hopErr error
	r.hop = func(ctx context.Context, h probe.Hop, source string) (time.Duration, error) {
		return 3 * time.Millisecond, hopErr
	}
	pathRes := pathResult{result: agentv1.Result_RESULT_OK, observed: "198.51.100.7", bytes: 900}
	r.path = func(ctx context.Context, p *agentv1.PathProbe) pathResult { return pathRes }
	cfg := &agentv1.RouteHealth{
		Hops:  []*agentv1.HopCheck{{CheckId: "h1", RouteInstanceId: "r1", SegmentIndex: 0, Kind: "tcp", Address: "192.0.2.1:20001"}},
		Paths: []*agentv1.PathProbe{{CheckId: "p1", RouteInstanceId: "r1", ExpectEgressAddress: "198.51.100.7"}},
	}
	if err := r.Set(cfg); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r.Round(ctx, "hop")
	got := byID(rec.last())["hop/h1"]
	if got.Result != agentv1.Result_RESULT_OK || got.ConsecutiveSuccesses != 1 || got.LatencyMs != 3 {
		t.Fatalf("first hop result: %v", got)
	}
	hopErr = &probe.Failure{Code: "refused", Err: errors.New("connection refused")}
	r.Round(ctx, "hop")
	r.Round(ctx, "hop")
	got = byID(rec.last())["hop/h1"]
	if got.Result != agentv1.Result_RESULT_FAILED || got.ConsecutiveFailures != 2 || got.ConsecutiveSuccesses != 0 || got.ErrorCode != "refused" {
		t.Fatalf("after two failures: %v", got)
	}

	r.Round(ctx, "path")
	p := byID(rec.last())["path/p1"]
	if p.Result != agentv1.Result_RESULT_OK || p.ObservedEgressAddress != "198.51.100.7" || p.ProbeBytes != 900 || p.ConsecutiveSuccesses != 1 {
		t.Fatalf("path: %v", p)
	}
	// An inconclusive result (the echo endpoint is down) counts as
	// neither: one more success is the second in a row.
	pathRes = pathResult{result: agentv1.Result_RESULT_INCONCLUSIVE, code: "echo_unreachable"}
	r.Round(ctx, "path")
	if p := byID(rec.last())["path/p1"]; p.ConsecutiveSuccesses != 1 || p.ConsecutiveFailures != 0 || p.ErrorCode != "echo_unreachable" {
		t.Fatalf("inconclusive path: %v", p)
	}
	pathRes = pathResult{result: agentv1.Result_RESULT_OK}
	r.Round(ctx, "path")
	if p := byID(rec.last())["path/p1"]; p.ConsecutiveSuccesses != 2 {
		t.Fatalf("path after inconclusive: %v", p)
	}
	// No UDP check without a UDP echo address.
	n := len(rec.reports)
	r.Round(ctx, "path_udp")
	if len(rec.reports) != n {
		t.Fatal("a UDP round ran with no UDP checks")
	}
}

func TestSetKeepsCountsAndPersists(t *testing.T) {
	rec := &recorder{}
	r := newRunner(t, rec)
	r.hop = func(ctx context.Context, h probe.Hop, source string) (time.Duration, error) {
		return 0, &probe.Failure{Code: "timeout", Err: errors.New("i/o timeout")}
	}
	cfg := &agentv1.RouteHealth{Hops: []*agentv1.HopCheck{
		{CheckId: "keep", RouteInstanceId: "r1", Kind: "tcp", Password: "node-secret"},
		{CheckId: "drop", RouteInstanceId: "r2", Kind: "tcp"},
	}}
	r.Set(cfg)
	ctx := context.Background()
	r.Round(ctx, "hop")
	r.Round(ctx, "hop")

	// A new set without "drop": the control plane gets the latest result
	// of "keep" at once, with its counts, and none of "drop".
	r.Set(&agentv1.RouteHealth{Hops: cfg.Hops[:1]})
	rep := byID(rec.last())
	if len(rep) != 1 || rep["hop/keep"].ConsecutiveFailures != 2 {
		t.Fatalf("report after a new set: %v", rec.last())
	}
	r.Round(ctx, "hop")
	if k := byID(rec.last())["hop/keep"]; k.ConsecutiveFailures != 3 {
		t.Fatalf("counts restarted: %v", k)
	}

	// The set survives a restart, and its file is readable by root only.
	fi, err := os.Stat(filepath.Join(r.StateDir, File))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("checks file: %v %v", fi, err)
	}
	again := &Runner{StateDir: r.StateDir, Log: r.Log}
	if err := again.Load(); err != nil {
		t.Fatal(err)
	}
	if len(again.cfg.Hops) != 1 || again.cfg.Hops[0].Password != "node-secret" {
		t.Fatalf("loaded checks: %v", again.cfg)
	}
	// An empty set stops everything.
	r.Set(&agentv1.RouteHealth{})
	if _, n, _ := r.interval("hop"); n != 0 {
		t.Fatalf("%d hop checks after an empty set", n)
	}
}

func TestChecksRunWhileOffline(t *testing.T) {
	rec := &recorder{fail: true}
	r := newRunner(t, rec)
	r.hop = func(ctx context.Context, h probe.Hop, source string) (time.Duration, error) {
		return 0, nil
	}
	r.Set(&agentv1.RouteHealth{HopIntervalSeconds: 1, Hops: []*agentv1.HopCheck{{CheckId: "h", Kind: "tcp"}}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	// Wait for three counted results, not three started checks: a round
	// still running when Run stops drops its results, so stopping right
	// after the third check starts can leave two.
	deadline := time.Now().Add(5 * time.Second)
	for {
		latest := r.Latest()
		if len(latest) == 1 && latest[0].ConsecutiveSuccesses >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("latest after 5 seconds of offline rounds: %v", latest)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	// Nothing was sent, but the counts are kept for the next connection.
	if rec.last() != nil {
		t.Fatal("reports while not connected")
	}
	rec.fail = false
	r.Set(&agentv1.RouteHealth{HopIntervalSeconds: 1, Hops: []*agentv1.HopCheck{{CheckId: "h", Kind: "tcp"}}})
	if l := rec.last(); l == nil || l.Results[0].ConsecutiveSuccesses < 3 {
		t.Fatalf("report on reconnect: %v", l)
	}
}

// TestHTTPConnectHop checks that an http_connect hop reaches the check with
// its target and credentials, and that its failure code is reported as the
// check gave it.
func TestHTTPConnectHop(t *testing.T) {
	rec := &recorder{}
	r := newRunner(t, rec)
	var got probe.Hop
	r.hop = func(ctx context.Context, h probe.Hop, source string) (time.Duration, error) {
		got = h
		return 0, &probe.Failure{Code: probe.CodeHTTPAuth, Err: errors.New("the proxy rejected the username or password (407 Proxy Authentication Required)")}
	}
	cfg := &agentv1.RouteHealth{Hops: []*agentv1.HopCheck{{CheckId: "h1", RouteInstanceId: "r1", SegmentIndex: 1, Kind: "http_connect",
		Address: "192.0.2.9:3128", Username: "exit", Password: "proxy-password", ConnectTarget: "cp.example.com:443"}}}
	if err := r.Set(cfg); err != nil {
		t.Fatal(err)
	}
	r.Round(context.Background(), "hop")
	if got.Kind != "http_connect" || got.Address != "192.0.2.9:3128" || got.ConnectTarget != "cp.example.com:443" || got.Username != "exit" || got.Password != "proxy-password" {
		t.Fatalf("the check got %+v", got)
	}
	res := byID(rec.last())["hop/h1"]
	if res.Result != agentv1.Result_RESULT_FAILED || res.ErrorCode != probe.CodeHTTPAuth || res.SegmentIndex != 1 {
		t.Fatalf("result: %v", res)
	}
}

// TestUDPEgress checks the address a UDP check expects: the UDP one when it
// is set, else the route's.
func TestUDPEgress(t *testing.T) {
	for _, c := range []struct{ expect, expectUDP, code string }{
		{"192.0.2.2", "", ""},
		{"192.0.2.1", "", "egress_mismatch"},
		{"192.0.2.1", "192.0.2.2", ""},
		{"192.0.2.2", "192.0.2.3", "egress_mismatch"},
		{"", "", ""},
	} {
		p := &agentv1.PathProbe{ExpectEgressAddress: c.expect, ExpectUdpEgressAddress: c.expectUDP}
		if pr := udpResult(p, "192.0.2.2", nil); pr.code != c.code || (pr.result == agentv1.Result_RESULT_OK) != (c.code == "") || pr.observed != "192.0.2.2" {
			t.Errorf("%+v: %+v", c, pr)
		}
	}
	if pr := udpResult(&agentv1.PathProbe{}, "", &probe.Failure{Code: "udp", Err: errors.New("no answer")}); pr.result != agentv1.Result_RESULT_FAILED || pr.code != "udp" {
		t.Errorf("no answer: %+v", pr)
	}
}

// sentBytes adds up the probe bytes of every report sent so far.
func (r *recorder) sentBytes() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var n uint64
	for _, rep := range r.reports {
		for _, res := range rep.Results {
			n += res.ProbeBytes
		}
	}
	return n
}

func (r *recorder) setFail(fail bool) {
	r.mu.Lock()
	r.fail = fail
	r.mu.Unlock()
}

// TestUnsentProbeBytes checks that the probe bytes of rounds whose results
// were not sent go with the next report that is, once.
func TestUnsentProbeBytes(t *testing.T) {
	rec := &recorder{}
	r := newRunner(t, rec)
	r.path = func(ctx context.Context, p *agentv1.PathProbe) pathResult {
		return pathResult{result: agentv1.Result_RESULT_OK, bytes: 100}
	}
	cfg := &agentv1.RouteHealth{Paths: []*agentv1.PathProbe{{CheckId: "p1", RouteInstanceId: "r1"}}}
	if err := r.Set(cfg); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	bytes := func() uint64 { return byID(rec.last())["path/p1"].ProbeBytes }

	// Three rounds while not connected, then one that is sent: it carries
	// all four rounds' bytes, and the next carries only its own.
	rec.setFail(true)
	for range 3 {
		r.Round(ctx, "path")
	}
	rec.setFail(false)
	r.Round(ctx, "path")
	if b := bytes(); b != 400 {
		t.Fatalf("first report after three unsent rounds: %d bytes, want 400", b)
	}
	r.Round(ctx, "path")
	if b := bytes(); b != 100 {
		t.Fatalf("next report: %d bytes, want 100", b)
	}

	// Sent, not sent, sent.
	rec.setFail(true)
	r.Round(ctx, "path")
	rec.setFail(false)
	r.Round(ctx, "path")
	if b := bytes(); b != 200 {
		t.Fatalf("report after one unsent round: %d bytes, want 200", b)
	}
	if b := rec.sentBytes(); b != 700 {
		t.Fatalf("%d bytes sent in all after seven rounds, want 700", b)
	}

	// Bytes not sent go with the latest result that the control plane's
	// next set of checks asks for, on reconnect.
	rec.setFail(true)
	r.Round(ctx, "path")
	r.Round(ctx, "path")
	rec.setFail(false)
	if err := r.Set(cfg); err != nil {
		t.Fatal(err)
	}
	if b := bytes(); b != 200 {
		t.Fatalf("report on reconnect: %d bytes, want 200", b)
	}
	r.Round(ctx, "path")
	if b := bytes(); b != 100 {
		t.Fatalf("round after reconnect: %d bytes, want 100", b)
	}
	if b := rec.sentBytes(); b != 1000 {
		t.Fatalf("%d bytes sent in all after ten rounds, want 1000", b)
	}

	// A check that is dropped takes its unsent bytes with it.
	rec.setFail(true)
	r.Round(ctx, "path")
	rec.setFail(false)
	r.Set(&agentv1.RouteHealth{})
	r.Set(cfg)
	r.Round(ctx, "path")
	if b := bytes(); b != 100 {
		t.Fatalf("round after the check was dropped and set again: %d bytes, want 100", b)
	}
}

// TestUnsentProbeBytesRestart shows what the Runner's comment says: unsent
// probe bytes are kept in memory only, so an Agent that restarts loses
// them, and its first report carries only its own round's.
func TestUnsentProbeBytesRestart(t *testing.T) {
	rec := &recorder{fail: true}
	r := newRunner(t, rec)
	check := func(ctx context.Context, p *agentv1.PathProbe) pathResult {
		return pathResult{result: agentv1.Result_RESULT_OK, bytes: 100}
	}
	r.path = check
	cfg := &agentv1.RouteHealth{Paths: []*agentv1.PathProbe{{CheckId: "p1", RouteInstanceId: "r1"}}}
	r.Set(cfg)
	ctx := context.Background()
	r.Round(ctx, "path")
	r.Round(ctx, "path")

	again := &Runner{StateDir: r.StateDir, Log: r.Log, Report: rec.report}
	if err := again.Load(); err != nil {
		t.Fatal(err)
	}
	again.path = check
	rec.setFail(false)
	again.Round(ctx, "path")
	if b := byID(rec.last())["path/p1"].ProbeBytes; b != 100 {
		t.Fatalf("first report after a restart: %d bytes, want 100", b)
	}
}
