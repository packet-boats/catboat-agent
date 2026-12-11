// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// These tests run the real engine. Set CATBOAT_TEST_SINGBOX to a sing-box
// binary from an official release or to a Chantey binary; without it they
// are skipped.

func testDriver(t *testing.T) (*Driver, string) {
	t.Helper()
	bin := os.Getenv("CATBOAT_TEST_SINGBOX")
	if bin == "" {
		t.Skip("CATBOAT_TEST_SINGBOX is not set")
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?:sing-box|chantey) version (\S+)`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("unexpected version output: %s", out)
	}
	version := string(m[1])
	d := &Driver{StateDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	dir := d.engineDir(version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.binary(version), raw, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	os.WriteFile(filepath.Join(dir, "binary.sha256"), []byte(hex.EncodeToString(sum[:])), 0o644)
	t.Cleanup(d.Stop)
	return d, version
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func config(port int) []byte {
	return configOn("127.0.0.1", port)
}

func configOn(listen string, port int) []byte {
	return []byte(fmt.Sprintf(`{"log":{"level":"warn"},
"inbounds":[{"type":"mixed","tag":"in","listen":%q,"listen_port":%d}],
"route":{"rules":[{"network":["tcp","udp"],"action":"reject"}]}}`, listen, port))
}

func release(rev uint64, version string, cfg []byte) Release {
	sum := sha256.Sum256(cfg)
	return Release{Revision: rev, ConfigDigest: hex.EncodeToString(sum[:]), EngineVersion: version}
}

func listening(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func code(err error) string {
	var se *StepError
	if errors.As(err, &se) {
		return se.Code
	}
	return ""
}

func deploy(t *testing.T, d *Driver, rel Release, cfg []byte) {
	t.Helper()
	ctx := context.Background()
	if err := d.Prepare(ctx, rel, cfg); err != nil {
		t.Fatalf("prepare %d: %v", rel.Revision, err)
	}
	if err := d.Activate(ctx, rel.Revision, rel.ConfigDigest); err != nil {
		t.Fatalf("activate %d: %v", rel.Revision, err)
	}
	if err := d.Commit(rel.Revision); err != nil {
		t.Fatalf("commit %d: %v", rel.Revision, err)
	}
}

func runningRevision(d *Driver) uint64 {
	r, _, _ := d.Running()
	if r == nil {
		return 0
	}
	return r.Revision
}

// An invalid configuration is refused at prepare and nothing that is
// running changes.
func TestDriverInvalidConfigKeepsRunning(t *testing.T) {
	d, v := testDriver(t)
	p1 := freePort(t)
	cfg1 := config(p1)
	deploy(t, d, release(1, v, cfg1), cfg1)
	if !listening(p1) {
		t.Fatal("revision 1 is not serving")
	}
	before, _ := os.Readlink(d.currentLink())

	bad := []byte(`{"inbounds":[{"type":"no-such-inbound","tag":"x"}]}`)
	err := d.Prepare(context.Background(), release(2, v, bad), bad)
	if code(err) != "engine_check_failed" {
		t.Fatalf("prepare of an invalid config: got %v, want engine_check_failed", err)
	}
	if after, _ := os.Readlink(d.currentLink()); after != before {
		t.Fatalf("current changed from %s to %s", before, after)
	}
	if _, err := os.Stat(filepath.Join(d.releasesDir(), releaseName(2, release(2, v, bad).ConfigDigest))); !os.IsNotExist(err) {
		t.Fatal("a release directory was left for the invalid config")
	}
	if err := d.Activate(context.Background(), 2, release(2, v, bad).ConfigDigest); code(err) != "not_prepared" {
		t.Fatalf("activate of an unprepared revision: got %v, want not_prepared", err)
	}
	if runningRevision(d) != 1 || !listening(p1) {
		t.Fatal("revision 1 stopped serving")
	}

	wrong := release(3, v, cfg1)
	// Change the first digit: writing "00" over the first two left the digest
	// as it was for the ports whose digest starts with 00.
	flip := "0"
	if wrong.ConfigDigest[0] == '0' {
		flip = "1"
	}
	wrong.ConfigDigest = flip + wrong.ConfigDigest[1:]
	if err := d.Prepare(context.Background(), wrong, cfg1); code(err) != "config_digest_mismatch" {
		t.Fatalf("prepare with a wrong digest: got %v", err)
	}
}

// A configuration that passes "sing-box check" but does not start is
// replaced by last-known-good, and the Agent reports that it rolled back.
func TestDriverActivateFailureRestoresLKG(t *testing.T) {
	d, v := testDriver(t)
	p1, p2 := freePort(t), freePort(t)
	cfg1, cfg2 := config(p1), config(p2)
	deploy(t, d, release(1, v, cfg1), cfg1)

	rel2 := release(2, v, cfg2)
	if err := d.Prepare(context.Background(), rel2, cfg2); err != nil {
		t.Fatal(err)
	}
	// Something else takes the new port between prepare and activate.
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p2))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	err = d.Activate(context.Background(), 2, rel2.ConfigDigest)
	var se *StepError
	if !errors.As(err, &se) || se.Code != "engine_start_failed" || !se.RolledBack {
		t.Fatalf("activate with the port taken: got %v, want engine_start_failed with rollback", err)
	}
	if runningRevision(d) != 1 || !listening(p1) {
		t.Fatal("last-known-good is not serving after the failed activate")
	}
	if d.LKGRevision() != 1 {
		t.Fatalf("lkg revision %d, want 1", d.LKGRevision())
	}
	// The new release's exit during its start was the start's to handle: the
	// engine that exited is not restarted over last-known-good afterwards.
	_, pid, _ := d.Running()
	time.Sleep(restartDelay + time.Second)
	if _, got, _ := d.Running(); got != pid || runningRevision(d) != 1 || !listening(p1) {
		t.Fatalf("after the rollback the driver runs engine %d with revision %d, want engine %d with revision 1", got, runningRevision(d), pid)
	}
}

// An engine that exits on its own is started again, and again after a start
// that fails, until it serves.
func TestDriverRestartsAfterExit(t *testing.T) {
	d, v := testDriver(t)
	var logs lockedBuffer
	d.Log = slog.New(slog.NewTextHandler(&logs, nil))
	defer func(a, b time.Duration) { restartDelay, restartDelayMax = a, b }(restartDelay, restartDelayMax)
	restartDelay, restartDelayMax = 100*time.Millisecond, 400*time.Millisecond

	p1 := freePort(t)
	cfg1 := config(p1)
	deploy(t, d, release(1, v, cfg1), cfg1)
	_, pid, _ := d.Running()

	// Kill the engine and hold its port, so the first starts after it fail.
	syscall.Kill(pid, syscall.SIGKILL)
	var l net.Listener
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var err error
		if l, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p1)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the killed engine's port stays taken: %v", err)
		}
	}
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(logs.String(), "engine restart failed"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			l.Close()
			t.Fatal("no failed restart while the port was taken")
		}
	}
	l.Close()

	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, got, _ := d.Running(); got != 0 && got != pid && runningRevision(d) == 1 && listening(p1) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("revision 1 is not serving again after the engine was killed\n%s", logs.String())
		}
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// A release that starts but is not committed (its path check failed) is
// rolled back on request.
func TestDriverRollbackAfterActivate(t *testing.T) {
	d, v := testDriver(t)
	p1, p2 := freePort(t), freePort(t)
	cfg1, cfg2 := config(p1), config(p2)
	deploy(t, d, release(1, v, cfg1), cfg1)

	rel2 := release(2, v, cfg2)
	ctx := context.Background()
	if err := d.Prepare(ctx, rel2, cfg2); err != nil {
		t.Fatal(err)
	}
	if err := d.Activate(ctx, 2, rel2.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	if runningRevision(d) != 2 || !listening(p2) {
		t.Fatal("revision 2 is not serving")
	}
	if err := d.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if runningRevision(d) != 1 || !listening(p1) || listening(p2) {
		t.Fatal("rollback did not restore revision 1")
	}
	if err := d.Commit(2); code(err) != "not_running" {
		t.Fatalf("commit of a rolled back revision: got %v", err)
	}
}

// An inbound can move to another address on the same port. The new address
// conflicts with the one the engine listens on now, but the restart frees it.
func TestDriverMovesListenAddress(t *testing.T) {
	d, v := testDriver(t)
	p := freePort(t)
	cfg1, cfg2 := configOn("127.0.0.1", p), configOn("0.0.0.0", p)
	deploy(t, d, release(1, v, cfg1), cfg1)
	deploy(t, d, release(2, v, cfg2), cfg2)
	if runningRevision(d) != 2 || !listening(p) {
		t.Fatal("revision 2 is not serving")
	}
}

// An Agent that exits leaves the engine serving, and the next Agent process
// adopts it instead of starting another.
func TestDriverEngineOutlivesAgent(t *testing.T) {
	d, v := testDriver(t)
	p1 := freePort(t)
	cfg1 := config(p1)
	deploy(t, d, release(1, v, cfg1), cfg1)
	_, pid, _ := d.Running()

	d.Shutdown()
	time.Sleep(time.Second)
	if !listening(p1) {
		t.Fatal("the engine stopped with the Agent")
	}

	next := &Driver{StateDir: d.StateDir, Log: d.Log}
	t.Cleanup(next.Stop)
	if err := next.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, got, _ := next.Running(); got != pid {
		t.Fatalf("the next Agent runs engine %d, want the adopted %d", got, pid)
	}
	if runningRevision(next) != 1 || !listening(p1) {
		t.Fatal("revision 1 is not serving after the adoption")
	}
	if err := next.Check(context.Background()); err != nil {
		t.Fatalf("check after the adoption: %v", err)
	}

	next.Stop()
	time.Sleep(500 * time.Millisecond)
	if listening(p1) {
		t.Fatal("the engine is still serving after Stop")
	}
	if err := next.Check(context.Background()); err == nil {
		t.Fatal("check passed with the engine stopped")
	}
}

// Check passes with no release to serve, and fails when the current
// release is not running.
func TestDriverCheckWithoutEngine(t *testing.T) {
	d := &Driver{StateDir: t.TempDir(), Log: slog.New(slog.DiscardHandler)}
	if err := d.Check(context.Background()); err != nil {
		t.Fatalf("nothing deployed: %v", err)
	}
	if err := os.Symlink(filepath.Join(d.releasesDir(), "1"), d.currentLink()); err != nil {
		t.Fatal(err)
	}
	if err := d.Check(context.Background()); err == nil {
		t.Fatal("check passed with the current release not running")
	}
}

// As a child process with User set, the engine runs as that user with only
// the capability to bind ports below 1024 and no way to gain others,
// outlives the Agent and is adopted. It needs root and CATBOAT_TEST_ENGINE_USER, and is skipped
// otherwise.
func TestDriverChildAsUser(t *testing.T) {
	name := os.Getenv("CATBOAT_TEST_ENGINE_USER")
	if os.Geteuid() != 0 || name == "" {
		t.Skip("needs root and CATBOAT_TEST_ENGINE_USER")
	}
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	d, v := testDriver(t)
	d.User = name
	os.Chmod(filepath.Dir(d.StateDir), 0o755)
	port := 0
	for p := 1023; p >= 900 && port == 0; p-- {
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			l.Close()
			port = p
		}
	}
	if port == 0 {
		t.Fatal("no free port below 1024")
	}
	cfg := config(port)
	deploy(t, d, release(1, v, cfg), cfg)
	_, pid, _ := d.Running()
	status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if !regexp.MustCompile(`(?m)^Uid:\t` + u.Uid + `\t`).Match(status) {
		t.Fatalf("the engine does not run as %s (uid %s):\n%s", name, u.Uid, status)
	}
	if !regexp.MustCompile(`(?m)^CapEff:\t0000000000000400$`).Match(status) {
		t.Fatalf("the engine has other capabilities than CAP_NET_BIND_SERVICE:\n%s", status)
	}
	if !regexp.MustCompile(`(?m)^CapBnd:\t0000000000000400$`).Match(status) ||
		!regexp.MustCompile(`(?m)^NoNewPrivs:\t1$`).Match(status) {
		t.Fatalf("the engine could gain privileges:\n%s", status)
	}
	if !listening(port) {
		t.Fatalf("the engine does not serve on port %d", port)
	}

	d.Shutdown()
	next := &Driver{StateDir: d.StateDir, Log: d.Log, User: name}
	t.Cleanup(next.Stop)
	if err := next.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, got, _ := next.Running(); got != pid || !listening(port) {
		t.Fatalf("the next Agent runs engine %d, want the adopted %d", got, pid)
	}
	next.Stop()
	time.Sleep(500 * time.Millisecond)
	if listening(port) {
		t.Fatal("the engine is still serving after Stop")
	}
}

// With a unit, the engine runs under systemd: it outlives the Agent, is
// adopted from the unit, comes back after it is killed, and stops with Stop.
// It needs systemd and root, and is skipped otherwise. With
// CATBOAT_TEST_ENGINE_USER the engine runs as that user.
func TestDriverEngineUnit(t *testing.T) {
	if fi, err := os.Stat("/run/systemd/system"); err != nil || !fi.IsDir() || os.Geteuid() != 0 {
		t.Skip("needs systemd and root")
	}
	d, v := testDriver(t)
	d.Unit = fmt.Sprintf("chantey@test%d.service", os.Getpid())
	if d.User = os.Getenv("CATBOAT_TEST_ENGINE_USER"); d.User != "" {
		// The engine's user has to get through the directories above the
		// state directory, as through /var/lib.
		os.Chmod(filepath.Dir(d.StateDir), 0o755)
	}
	p1 := freePort(t)
	cfg1 := config(p1)
	deploy(t, d, release(1, v, cfg1), cfg1)
	_, pid, _ := d.Running()
	if got := d.unitPID(); got != pid || pid == 0 {
		t.Fatalf("the unit's main PID is %d, the engine's %d", got, pid)
	}
	if d.User != "" {
		u, err := user.Lookup(d.User)
		if err != nil {
			t.Fatal(err)
		}
		status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if !regexp.MustCompile(`(?m)^Uid:\t` + u.Uid + `\t`).Match(status) {
			t.Fatalf("the engine does not run as %s (uid %s):\n%s", d.User, u.Uid, status)
		}
	}

	d.Shutdown()
	next := &Driver{StateDir: d.StateDir, Log: d.Log, Unit: d.Unit, User: d.User}
	t.Cleanup(next.Stop)
	if err := next.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, got, _ := next.Running(); got != pid || !listening(p1) {
		t.Fatalf("the next Agent runs engine %d, want the adopted %d", got, pid)
	}

	syscall.Kill(pid, syscall.SIGKILL)
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, got, _ := next.Running(); got != pid && got != 0 && next.unitPID() == got && listening(p1) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the engine did not come back under its unit after it was killed")
		}
		time.Sleep(200 * time.Millisecond)
	}

	next.Stop()
	if next.unitPID() != 0 || listening(p1) {
		t.Fatal("the engine unit still runs after Stop")
	}
}

func TestParseSystemdVersion(t *testing.T) {
	for in, want := range map[string]int{
		"systemd 239 (239-82.el8_10.19)\n+PAM +AUDIT":   239,
		"systemd 255 (255.4-1ubuntu8.18)":               255,
		"systemd 257 (257-23.el10_2.2.alma.1-gdb72f78)": 257,
		"":          0,
		"something": 0,
		"systemd x": 0,
	} {
		if got := parseSystemdVersion(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}

func TestUnknownSetting(t *testing.T) {
	for in, want := range map[string]string{
		"Unknown assignment: LockPersonality=yes\n":                      "LockPersonality",
		"Cannot set property ProtectClock, or unknown property.\n":       "ProtectClock",
		"Failed to start transient service unit: Unit already exists.\n": "",
	} {
		if got := unknownSetting(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}

	skipped.Lock()
	saved := skipped.names
	skipped.names = nil
	skipped.Unlock()
	t.Cleanup(func() {
		skipped.Lock()
		skipped.names = saved
		skipped.Unlock()
	})
	if skipSetting("User") {
		t.Error("User may not be left out")
	}
	if !skipSetting("LockPersonality") || skipSetting("LockPersonality") {
		t.Error("LockPersonality is left out once")
	}
	d := &Driver{StateDir: t.TempDir(), Unit: "chantey@test.service"}
	for _, a := range d.unitArgs("/bin/engine", "/c.json") {
		if strings.HasPrefix(a, "LockPersonality=") {
			t.Error("a skipped setting is still passed")
		}
	}
}

func TestListenPorts(t *testing.T) {
	cfg := []byte(`{"inbounds":[
		{"type":"shadowsocks","listen":"0.0.0.0","listen_port":443},
		{"type":"hysteria2","listen":"203.0.113.10","listen_port":8443},
		{"type":"tuic","listen_port":9443},
		{"type":"socks","listen":"127.0.0.1","listen_port":0}],
		"services":[{"type":"ssm-api","listen":"127.0.0.1","listen_port":9001}]}`)
	if got := listenPorts(cfg); !slices.Equal(got, []string{"0.0.0.0:443", "127.0.0.1:9001"}) {
		t.Errorf("TCP: %v", got)
	}
	if got := udpPorts(cfg); !slices.Equal(got, []string{"203.0.113.10:8443", "0.0.0.0:9443"}) {
		t.Errorf("UDP only: %v", got)
	}
}

// A Hysteria2 inbound listens on UDP only, with a certificate the Agent
// made, named relative to the state directory as the control plane does.
func TestDriverUDPOnlyInbound(t *testing.T) {
	d, v := testDriver(t)
	t.Cleanup(d.Stop)
	const id = "6f0c1a9e-3b2d-4c5e-8f70-112233445566"
	if _, err := d.SelfSignedCertificate(id, "", nil, false); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.LocalAddr().(*net.UDPAddr).Port
	cfg := []byte(fmt.Sprintf(`{"log":{"level":"warn"},
"inbounds":[{"type":"hysteria2","tag":"in","listen":"127.0.0.1","listen_port":%d,"users":[{"name":"a","password":"pw"}],
  "tls":{"enabled":true,"alpn":["h3"],"certificate_path":"certificates/%s/cert.pem","key_path":"certificates/%s/key.pem"}}],
"route":{"rules":[{"network":["tcp","udp"],"action":"reject"}]}}`, port, id, id))
	if err := d.Prepare(context.Background(), release(1, v, cfg), cfg); code(err) != "port_in_use" {
		t.Fatalf("with the UDP port taken: %v, want port_in_use", err)
	}
	l.Close()
	deploy(t, d, release(1, v, cfg), cfg) // waits until the engine is ready
	if !udpBound(fmt.Sprintf("127.0.0.1:%d", port)) {
		t.Fatal("the engine is not bound to the UDP port")
	}
}
