// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/packet-boats/catboat-agent/internal/portowner"
	"github.com/packet-boats/catboat-agent/internal/state"
)

// fakeService is a systemd service holding a TCP port, behind a fake
// systemctl.
type fakeService struct {
	t       *testing.T
	unit    string
	port    int
	mu      sync.Mutex
	l       net.Listener
	enabled bool
	calls   []string
}

func newFakeService(t *testing.T, unit string, enabled bool) *fakeService {
	s := &fakeService{t: t, unit: unit, enabled: enabled}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.l, s.port = l, l.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() {
		s.mu.Lock()
		if s.l != nil {
			s.l.Close()
		}
		s.mu.Unlock()
	})
	oldCtl, oldHolders := systemctl, portHolders
	systemctl = s.systemctl
	portHolders = func(proto string, p int) []portowner.Owner {
		s.mu.Lock()
		defer s.mu.Unlock()
		if proto == "tcp" && p == s.port && s.l != nil {
			return []portowner.Owner{{PID: 812, Comm: "sing-box", Unit: unit}}
		}
		return nil
	}
	oldUnits := runtimeUnits
	runtimeUnits = t.TempDir()
	t.Cleanup(func() { systemctl, portHolders, runtimeUnits = oldCtl, oldHolders, oldUnits })
	return s
}

func (s *fakeService) systemctl(_ context.Context, args ...string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(args) == 1 && args[0] == "daemon-reload" {
		return "", nil
	}
	s.calls = append(s.calls, strings.Join(args, " "))
	if len(args) != 2 || args[1] != s.unit {
		return "", fmt.Errorf("unexpected systemctl %v", args)
	}
	switch args[0] {
	case "is-enabled":
		if s.enabled {
			return "enabled", nil
		}
		return "disabled", errors.New("exit status 1")
	case "is-active":
		if s.l != nil {
			return "active", nil
		}
		return "inactive", errors.New("exit status 3")
	case "stop":
		if s.l != nil {
			s.l.Close()
			s.l = nil
		}
	case "start":
		if s.l == nil {
			if s.keptStopped() {
				return "Assertion failed on job for " + s.unit, errors.New("exit status 1")
			}
			l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", s.port))
			if err != nil {
				return "address in use", err
			}
			s.l = l
		}
	case "enable":
		s.enabled = true
	case "disable":
		s.enabled = false
	}
	return "", nil
}

// keptStopped says whether systemd would refuse to start the service.
func (s *fakeService) keptStopped() bool {
	_, err := os.Stat(keptDropIn(s.unit))
	return err == nil
}

func (s *fakeService) state() (running, enabled bool, calls []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.l != nil, s.enabled, slices.Clone(s.calls)
}

// takeoverSetup runs revision 1 on a port of its own and prepares revision
// 2, which listens on the service's port and may take it over.
func takeoverSetup(t *testing.T, enabled bool) (*Driver, *fakeService, Release, chan TakeoverResult) {
	d, v := testDriver(t)
	results := make(chan TakeoverResult, 4)
	d.OnTakeover = func(r TakeoverResult) { results <- r }
	svc := newFakeService(t, "sing-box.service", enabled)
	cfg1 := config(freePort(t))
	deploy(t, d, release(1, v, cfg1), cfg1)
	cfg2 := config(svc.port)
	rel := release(2, v, cfg2)
	if err := d.Prepare(context.Background(), rel, cfg2); code(err) != "port_in_use" {
		t.Fatalf("prepare without the take-over: %v", err)
	}
	rel.TakeOverUnit = "sing-box.service"
	if err := d.Prepare(context.Background(), rel, cfg2); err != nil {
		t.Fatalf("prepare with the take-over: %v", err)
	}
	return d, svc, rel, results
}

// startService tries to start the service, as another program on the
// server might.
func startService(svc *fakeService) error {
	_, err := systemctl(context.Background(), "start", svc.unit)
	return err
}

func TestTakeoverVerified(t *testing.T) {
	d, svc, rel, results := takeoverSetup(t, true)
	ctx := context.Background()
	if err := d.Activate(ctx, rel.Revision, rel.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	if !listening(svc.port) || runningRevision(d) != 2 {
		t.Fatal("the release does not listen on the service's port")
	}
	if err := d.VerifyDone(ctx, 2, nil); err != nil {
		t.Fatal(err)
	}
	r := <-results
	if !r.Succeeded || !r.KeptStopped || r.Unit != "sing-box.service" || r.Revision != 2 || !slices.Equal(r.Ports, []string{fmt.Sprintf("127.0.0.1:%d/tcp", svc.port)}) {
		t.Fatalf("result %+v", r)
	}
	if _, pending := d.pendingTakeover(); !pending || !svc.keptStopped() {
		t.Fatalf("after verification: pending %v, kept stopped %v", pending, svc.keptStopped())
	}
	if err := d.Commit(2); err != nil {
		t.Fatal(err)
	}
	if len(results) != 0 {
		t.Fatalf("the commit told it again: %+v", <-results)
	}
	running, enabled, calls := svc.state()
	if running || enabled || !slices.Equal(calls, []string{"is-enabled sing-box.service", "stop sing-box.service", "disable sing-box.service"}) {
		t.Fatalf("service running %v enabled %v, systemctl %v", running, enabled, calls)
	}
	if _, pending := d.pendingTakeover(); pending {
		t.Fatal("still pending")
	}
}

// A service that was taken over can't start while the running release or
// last-known-good listens on its ports, and can once neither does.
func TestTakeoverKeptStopped(t *testing.T) {
	d, svc, rel, _ := takeoverSetup(t, true)
	ctx := context.Background()
	if err := d.Activate(ctx, 2, rel.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyDone(ctx, 2, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.Commit(2); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(keptDropIn(svc.unit))
	if err != nil || !strings.Contains(string(b), "\n[Unit]\nAssertPathExists=!"+keptDropIn(svc.unit)+"\n") {
		t.Fatalf("drop-in %v\n%s", err, b)
	}
	if startService(svc) == nil {
		t.Fatal("the service started")
	}
	cfg3 := config(freePort(t))
	rel3 := release(3, rel.EngineVersion, cfg3)
	if err := d.Prepare(ctx, rel3, cfg3); err != nil {
		t.Fatal(err)
	}
	if err := d.Activate(ctx, 3, rel3.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	if !svc.keptStopped() {
		t.Fatal("let go before the commit, while last-known-good listens on the port")
	}
	if err := d.Commit(3); err != nil {
		t.Fatal(err)
	}
	if svc.keptStopped() || len(d.keptUnits()) != 0 {
		t.Fatal("still kept stopped")
	}
	if _, err := os.Stat(runtimeUnits + "/" + svc.unit + ".d"); !os.IsNotExist(err) {
		t.Fatalf("the drop-in's directory: %v", err)
	}
	if err := startService(svc); err != nil {
		t.Fatal(err)
	}
}

// After a reboot Resume keeps the service stopped again, unless the
// operator took the drop-in away and turned the service on.
func TestTakeoverKeptStoppedResume(t *testing.T) {
	d, svc, rel, _ := takeoverSetup(t, true)
	ctx := context.Background()
	if err := d.Activate(ctx, 2, rel.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	if err := d.Commit(2); err != nil {
		t.Fatal(err)
	}
	if !svc.keptStopped() {
		t.Fatal("not kept stopped after a commit without a verification")
	}
	resume := func() *Driver {
		d.Stop()
		os.RemoveAll(runtimeUnits + "/" + svc.unit + ".d")
		d2 := &Driver{StateDir: d.StateDir, Log: slog.New(slog.DiscardHandler)}
		t.Cleanup(d2.Stop)
		if err := d2.Resume(ctx); err != nil {
			t.Fatal(err)
		}
		return d2
	}
	d = resume()
	if !svc.keptStopped() {
		t.Fatal("not kept stopped after a reboot")
	}
	svc.mu.Lock()
	svc.enabled = true
	svc.mu.Unlock()
	d = resume()
	if svc.keptStopped() || len(d.keptUnits()) != 0 {
		t.Fatal("kept stopped although the operator enabled it")
	}
}

// When the Host leaves Catboat the service can start again.
func TestTakeoverLetGo(t *testing.T) {
	d, svc, rel, _ := takeoverSetup(t, true)
	if err := d.Activate(context.Background(), 2, rel.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	if err := d.Commit(2); err != nil {
		t.Fatal(err)
	}
	d.Stop()
	d.LetServicesGo()
	if svc.keptStopped() || len(d.keptUnits()) != 0 {
		t.Fatal("still kept stopped")
	}
	if err := startService(svc); err != nil {
		t.Fatal(err)
	}
}

func TestTakeoverVerificationFails(t *testing.T) {
	d, svc, rel, results := takeoverSetup(t, true)
	ctx := context.Background()
	if err := d.Activate(ctx, rel.Revision, rel.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	err := d.VerifyDone(ctx, 2, &StepError{Code: "path_check_failed", Detail: "r1: timeout"})
	var se *StepError
	if !errors.As(err, &se) || se.Code != "path_check_failed" || !se.RolledBack || !strings.Contains(se.Detail, "started again") {
		t.Fatalf("verify: %v", err)
	}
	if r := <-results; r.Succeeded || r.Reason != "verification_failed" || r.Error != "" {
		t.Fatalf("result %+v", r)
	}
	running, enabled, _ := svc.state()
	if !running || !enabled || runningRevision(d) != 1 {
		t.Fatalf("service running %v enabled %v, engine on revision %d", running, enabled, runningRevision(d))
	}
}

// Unless verified in time the Agent gives the ports back on its own, and a
// service that was not enabled stays so.
func TestTakeoverWindow(t *testing.T) {
	old := TakeoverWindow
	TakeoverWindow = 500 * time.Millisecond
	t.Cleanup(func() { TakeoverWindow = old })
	d, svc, rel, results := takeoverSetup(t, false)
	if err := d.Activate(context.Background(), rel.Revision, rel.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-results:
		if r.Succeeded || r.Reason != "not_verified_in_time" {
			t.Fatalf("result %+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("not reverted")
	}
	running, enabled, calls := svc.state()
	if !running || enabled || slices.Contains(calls, "disable sing-box.service") || slices.Contains(calls, "enable sing-box.service") {
		t.Fatalf("service running %v enabled %v, systemctl %v", running, enabled, calls)
	}
	if runningRevision(d) != 1 {
		t.Fatalf("engine on revision %d", runningRevision(d))
	}
	if err := d.Commit(2); code(err) != "not_running" {
		t.Fatalf("commit after the window: %v", err)
	}
}

// A control-plane rollback gives the ports back too, also after the release
// passed verification and after the Agent restarted: another Host of the
// same deployment may have failed.
func TestTakeoverRollback(t *testing.T) {
	for _, c := range []struct {
		name            string
		verify, restart bool
	}{{"before verification", false, false}, {"after verification", true, false}, {"after verification and a restart", true, true}} {
		t.Run(c.name, func(t *testing.T) {
			d, svc, rel, results := takeoverSetup(t, true)
			ctx := context.Background()
			if err := d.Activate(ctx, rel.Revision, rel.ConfigDigest); err != nil {
				t.Fatal(err)
			}
			if c.verify {
				if err := d.VerifyDone(ctx, 2, nil); err != nil {
					t.Fatal(err)
				}
				if r := <-results; !r.Succeeded || !r.KeptStopped {
					t.Fatalf("result %+v", r)
				}
			}
			if c.restart {
				d.Stop()
				tk, _ := d.pendingTakeover()
				tk.Deadline = time.Now().Add(-time.Second)
				if err := writeTakeover(d, *tk); err != nil {
					t.Fatal(err)
				}
				d = &Driver{StateDir: d.StateDir, Log: slog.New(slog.DiscardHandler), OnTakeover: d.OnTakeover}
				t.Cleanup(d.Stop)
				if err := d.Resume(ctx); err != nil {
					t.Fatal(err)
				}
				if running, _, _ := svc.state(); running || runningRevision(d) != 2 {
					t.Fatalf("a verified take-over was given back, engine on revision %d", runningRevision(d))
				}
			}
			if err := d.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if r := <-results; r.Succeeded || r.Reason != "rolled_back" || r.Error != "" {
				t.Fatalf("result %+v", r)
			}
			if running, enabled, _ := svc.state(); !running || !enabled || runningRevision(d) != 1 || svc.keptStopped() {
				t.Fatal("not given back")
			}
		})
	}
}

// An Agent that restarts after the window ran out finishes the take-over.
func TestTakeoverResumed(t *testing.T) {
	d, svc, rel, results := takeoverSetup(t, true)
	ctx := context.Background()
	if err := d.Activate(ctx, rel.Revision, rel.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	// The Agent stops (the engine with it, as a child) before the window
	// ends; the next one starts after.
	d.toMu.Lock()
	d.toTimer.Stop()
	d.toMu.Unlock()
	d.Stop()
	tk, ok := d.pendingTakeover()
	if !ok {
		t.Fatal("no pending take-over recorded")
	}
	tk.Deadline = time.Now().Add(-time.Second)
	if err := writeTakeover(d, *tk); err != nil {
		t.Fatal(err)
	}
	d2 := &Driver{StateDir: d.StateDir, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnTakeover: func(r TakeoverResult) { results <- r }}
	t.Cleanup(d2.Stop)
	if err := d2.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if r := <-results; r.Reason != "not_verified_in_time" || r.Error != "" {
		t.Fatalf("result %+v", r)
	}
	if running, enabled, _ := svc.state(); !running || !enabled || runningRevision(d2) != 1 {
		t.Fatalf("not given back: engine on revision %d", runningRevision(d2))
	}
	if _, err := os.Stat(d.takeoverFile()); !os.IsNotExist(err) {
		t.Fatal("take-over still recorded")
	}
}

func writeTakeover(d *Driver, t takeover) error {
	return state.WriteJSON(d.takeoverFile(), t, 0o600)
}

// TestTakeoverSystemd takes over a real service: a Chantey that systemd
// runs as the Host's proxy server, holding a port. It finds the service
// from /proc, gives the port back when verification fails and keeps it
// once verified. It needs root and a running systemd, as in
// test/distros/inside.sh, and CATBOAT_TEST_TAKEOVER_UNIT set.
func TestTakeoverSystemd(t *testing.T) {
	if os.Getenv("CATBOAT_TEST_TAKEOVER_UNIT") == "" {
		t.Skip("CATBOAT_TEST_TAKEOVER_UNIT is not set")
	}
	d, v := testDriver(t)
	ctx := context.Background()
	const unit = "cb-takeover-test.service"
	ctl := func(args ...string) string {
		out, _ := systemctl(ctx, args...)
		return out
	}
	port := freePort(t)
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/config.json", config(port), 0o644); err != nil {
		t.Fatal(err)
	}
	unitFile := "/etc/systemd/system/" + unit
	if err := os.WriteFile(unitFile, []byte(fmt.Sprintf("[Unit]\nDescription=the proxy server before Catboat\n[Service]\nExecStart=%s run -c %s/config.json\n[Install]\nWantedBy=multi-user.target\n",
		os.Getenv("CATBOAT_TEST_SINGBOX"), dir)), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctl("disable", "--now", unit)
		os.Remove(unitFile)
		ctl("daemon-reload")
	})
	ctl("daemon-reload")
	if out, err := systemctl(ctx, "enable", "--now", unit); err != nil {
		t.Fatalf("enable --now: %v %s", err, out)
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for i := 0; i < 100 && !cond(); i++ {
			time.Sleep(100 * time.Millisecond)
		}
		if !cond() {
			t.Fatalf("not %s", what)
		}
	}
	waitFor("listening", func() bool { return listening(port) })

	results := make(chan TakeoverResult, 4)
	d.OnTakeover = func(r TakeoverResult) { results <- r }
	cfg1 := config(freePort(t))
	deploy(t, d, release(1, v, cfg1), cfg1)
	cfg2 := config(port)
	rel := release(2, v, cfg2)
	if err := d.Prepare(ctx, rel, cfg2); code(err) != "port_in_use" || !strings.Contains(err.Error(), "unit "+unit) {
		t.Fatalf("prepare without the take-over: %v", err)
	}
	rel.TakeOverUnit = unit
	if err := d.Prepare(ctx, rel, cfg2); err != nil {
		t.Fatalf("prepare with the take-over: %v", err)
	}

	// Verification fails: the service comes back.
	if err := d.Activate(ctx, 2, rel.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	if a, e := ctl("is-active", unit), ctl("is-enabled", unit); a != "inactive" || e != "disabled" || !listening(port) {
		t.Fatalf("after activate: %s, %s, listening %v", a, e, listening(port))
	}
	if err := d.VerifyDone(ctx, 2, &StepError{Code: "path_check_failed", Detail: "r1"}); code(err) != "path_check_failed" {
		t.Fatalf("verify: %v", err)
	}
	if r := <-results; r.Succeeded || r.Error != "" {
		t.Fatalf("result %+v", r)
	}
	if a, e := ctl("is-active", unit), ctl("is-enabled", unit); a != "active" || e != "enabled" || runningRevision(d) != 1 {
		t.Fatalf("after verification failed: %s, %s, revision %d", a, e, runningRevision(d))
	}
	waitFor("listening again", func() bool { return listening(port) })

	// Verified and committed: the service stays stopped and disabled, and
	// nothing starts it while the engine holds its port. Its unit file is
	// in /etc/systemd/system, where it can't be masked.
	if err := d.Activate(ctx, 2, rel.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyDone(ctx, 2, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.Commit(2); err != nil {
		t.Fatal(err)
	}
	if r := <-results; !r.Succeeded {
		t.Fatalf("result %+v", r)
	}
	if a, e := ctl("is-active", unit), ctl("is-enabled", unit); a != "inactive" || e != "disabled" || !listening(port) {
		t.Fatalf("after commit: %s, %s, listening %v", a, e, listening(port))
	}
	for _, verb := range []string{"start", "restart"} {
		if out, err := systemctl(ctx, verb, unit); err == nil || !strings.Contains(out, "Assertion failed") {
			t.Fatalf("%s: %v %s", verb, err, out)
		}
	}
	if out := ctl("status", "--no-pager", unit); !strings.Contains(out, KeptStoppedDropIn) {
		t.Fatalf("status does not name the drop-in:\n%s", out)
	}
	if a := ctl("is-active", unit); a != "inactive" || !listening(port) {
		t.Fatalf("after starts: %s, listening %v", a, listening(port))
	}

	// Catboat moves to another port: the service can have its own again.
	cfg3 := config(freePort(t))
	deploy(t, d, release(3, v, cfg3), cfg3)
	if out, err := systemctl(ctx, "enable", "--now", unit); err != nil {
		t.Fatalf("enable --now after Catboat left the port: %v %s", err, out)
	}
	waitFor("listening once Catboat left the port", func() bool { return listening(port) })
	if a := ctl("is-active", unit); a != "active" {
		t.Fatalf("after Catboat left the port: %s", a)
	}
}
