// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/packet-boats/catboat-agent/diagnose"
	"github.com/packet-boats/catboat-agent/internal/auditlog"
)

const (
	devKey    = "Zk3pQ9vL2mX8rT5wB1nC7yH4"
	linkPSK   = "c2VjcmV0LWxpbmstcHNrLWZvci10ZXN0cw=="
	realityPK = "uJ8sK2mN4pQ6rT8vX0zB2dF4hJ6lN8pR0tV2xZ4bD6f"
	vlessUUID = "6c1f2a5e-9b3d-4e7f-8a2c-1d0e3f4a5b6c"
	keyLine   = "MHcCAQEEIBkg4LVWM9nuwNSk3yByxZpYRTBnVJk5jOWZhBhcVbUKoAoGCCqGSM49"
	proxyPass = "http-proxy-pass-7Qx2v"
)

func writeFile(t *testing.T, p, body string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fixture is an enrolled Host's state directory with one deployed
// revision, and a procfs with an engine process.
func fixture(t *testing.T) (state, proc string) {
	state, proc = t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(state, "enrollment.json"), `{"server":"203.0.113.10:8444","server_name":"cp.example.com","agent_id":"a1","host_id":"h1","tenant_id":"t1"}`)
	writeFile(t, filepath.Join(state, "deployment.json"), `{"active_revision":3,"lkg_revision":3,"engine_version":"1.14.4"}`)
	rel := filepath.Join(state, "releases", "3")
	writeFile(t, filepath.Join(rel, "config.json"), `{"inbounds":[{"type":"shadowsocks","tag":"ingress-r1","listen_port":8443,"password":"`+linkPSK+`"},
	  {"type":"vless","tag":"link-r1","listen_port":9443,"users":[{"name":"c1","uuid":"`+vlessUUID+`"}],"tls":{"reality":{"private_key":"`+realityPK+`"}}}],
	  "outbounds":[{"type":"http","tag":"egress-r1","server":"198.51.100.7","server_port":3128,"username":"exit","password":"`+proxyPass+`"}],
	  "services":[{"type":"api","tag":"api","listen_port":19090,"secret":"api-secret-value"}]}`)
	writeFile(t, filepath.Join(rel, "meta.json"), `{"revision":3,"config_digest":"`+strings.Repeat("d", 64)+`","engine_version":"1.14.4","managed_inbounds":[{"tag":"ingress-r1","static_users":{"c1":"`+linkPSK+`"}}]}`)
	os.Symlink(rel, filepath.Join(state, "current"))
	writeFile(t, filepath.Join(state, "users.json"), `{"ingress-r1":{"dev-1":"`+devKey+`"}}`)
	writeFile(t, filepath.Join(state, "key.pem"), "-----BEGIN EC PRIVATE KEY-----\n"+keyLine+"\n-----END EC PRIVATE KEY-----\n")
	writeFile(t, filepath.Join(state, "audit-queue.json"), `{"next_seq":3,"queue":[{"seq":1},{"seq":2}]}`)
	writeFile(t, filepath.Join(state, "engine.pid"), "4242\n")
	writeFile(t, filepath.Join(proc, "4242", "comm"), "chantey\n")
	writeFile(t, filepath.Join(proc, "4242", "status"), "Name:\tchantey\nVmRSS:\t   20480 kB\n")
	writeFile(t, filepath.Join(proc, "4343", "comm"), "nginx\n")
	writeFile(t, filepath.Join(proc, "4343", "cgroup"), "0::/system.slice/nginx.service\n")
	writeFile(t, filepath.Join(proc, "4444", "comm"), "catboat-agent\n")
	writeFile(t, filepath.Join(proc, "4444", "cmdline"), "catboat-agent\x00run\x00")
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	writeFile(t, filepath.Join(proc, "net", "tcp"), header+
		"   0: 00000000:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1\n"+ // 8443, the engine
		"   1: 00000000:24CB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1\n"+ // 9419, nginx: not ours
		"   2: 00000000:4A9C 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1003 1\n"+ // 19100, the Agent
		"   3: 00000000:24FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004 1\n") // 9467? no: 0x24FB = 9467
	writeFile(t, filepath.Join(proc, "net", "udp"), header+
		"   0: 00000000:4A9C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1005 2\n")
	for pid, inodes := range map[string][]string{"4242": {"1001"}, "4343": {"1002", "1006"}, "4444": {"1003", "1005"}} {
		os.MkdirAll(filepath.Join(proc, pid, "fd"), 0o700)
		for i, n := range inodes {
			os.Symlink("socket:["+n+"]", filepath.Join(proc, pid, "fd", string(rune('3'+i))))
		}
	}
	// nginx also holds 9443, the VLESS link's port.
	writeFile(t, filepath.Join(proc, "net", "tcp6"), header+
		"   0: 00000000000000000000000000000000:24E3 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1006 1\n")
	return state, proc
}

func digestTree(t *testing.T, root string) map[string]string {
	out := map[string]string{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		s := sha256.Sum256(b)
		out[strings.TrimPrefix(p, root)] = hex.EncodeToString(s[:])
		return nil
	})
	return out
}

// TestDiagnose runs the Agent's checks on a Host with known secrets:
// none of them is in the file, raw or as base64;
// conflicts and the latency responder are found; the state directory is
// unchanged except for the event left for the audit queue.
func TestDiagnose(t *testing.T) {
	state, proc := fixture(t)
	before := digestTree(t, state)
	logs := func(context.Context, int) ([]string, error) {
		return []string{
			`time=2026-11-13T08:00:00Z level=INFO msg="connected to control plane" server=203.0.113.10:8444`,
			`time=2026-11-13T08:00:01Z level=WARN msg="device key in a log line" key=` + devKey,
			`time=2026-11-13T08:00:02Z level=WARN msg=oops detail="psk ` + linkPSK + ` uuid ` + vlessUUID + `"`,
			`time=2026-11-13T08:00:03Z level=INFO msg="webhook" url=https://hooks.example.com/x?password=hunter2 header="Authorization: Bearer abc.def.ghi"`,
			`time=2026-11-13T08:00:04Z level=WARN msg="engine: outbound/http[egress-r1]: proxy auth ` + proxyPass + ` failed"`,
		}, nil
	}
	out := filepath.Join(t.TempDir(), "d.jsonl")
	sum, err := diagnose.Run(context.Background(), diagnose.Options{Path: out, Markdown: diagnose.MarkdownPath(out), Tool: "catboat-agent diagnose",
		Redactor: diagnose.NewRedactor(false, Secrets(state))},
		Checks(Options{StateDir: state, Version: "1.0.0", Capabilities: []string{"clock_offset"}, Proc: proc, Logs: logs}))
	if err != nil {
		t.Fatal(err)
	}
	if err := RecordAudit(state, "h1", sum, false, false); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{out, diagnose.MarkdownPath(out)} {
		b, _ := os.ReadFile(f)
		s := string(b)
		for _, secret := range []string{devKey, linkPSK, realityPK, vlessUUID, keyLine, "api-secret-value", "hunter2", "abc.def.ghi", "203.0.113.10", proxyPass} {
			for _, form := range []string{secret, base64.StdEncoding.EncodeToString([]byte(secret)), base64.RawURLEncoding.EncodeToString([]byte(secret))} {
				if strings.Contains(s, form) {
					t.Errorf("%s holds %q", filepath.Base(f), form)
				}
			}
		}
		if !strings.Contains(s, "[IP-1]") {
			t.Errorf("%s numbers no address", filepath.Base(f))
		}
	}
	lines := map[string]diagnose.Line{}
	for _, l := range readLines(t, out) {
		lines[l.Check] = l
	}
	if l := lines["ports"]; l.Status != diagnose.Failure || l.Code != "port_conflict" || !strings.Contains(mustJSON(l.Detail), `"process":"nginx"`) ||
		!strings.Contains(mustJSON(l.Detail), `"unit":"nginx.service"`) ||
		!strings.Contains(mustJSON(l.Detail), `"port":9443`) || strings.Contains(mustJSON(l.Detail), `"port":8443`) {
		t.Errorf("ports: %+v", l)
	}
	if l := lines["latency_responder"]; l.Status != diagnose.Success || !strings.Contains(mustJSON(l.Detail), `{"port":19100,"proto":"tcp"}`) {
		t.Errorf("latency: %+v", l)
	}
	if l := lines["engine_process"]; l.Status != diagnose.Success {
		t.Errorf("engine process: %+v", l)
	}
	if l := lines["queues"]; !strings.Contains(mustJSON(l.Detail), `"audit-queue_queued":2`) {
		t.Errorf("queues: %+v", l)
	}
	if l := lines["control_plane_tcp"]; l.Status != diagnose.Skipped {
		t.Errorf("network check ran without --network: %+v", l)
	}
	if l := lines["configuration"]; !strings.Contains(mustJSON(l.Detail), `"active_revision":3`) {
		t.Errorf("configuration: %+v", l)
	}

	after := digestTree(t, state)
	var inbox []string
	for p, d := range after {
		if strings.HasPrefix(p, "/audit-inbox/") {
			inbox = append(inbox, p)
			continue
		}
		if before[p] != d {
			t.Errorf("%s changed", p)
		}
	}
	if len(inbox) != 1 || len(after) != len(before)+1 {
		t.Fatalf("left %v", inbox)
	}

	// The running Agent adds it to its queue and removes it.
	l := &auditlog.Log{Dir: state, Log: slog.New(slog.DiscardHandler)}
	l.ImportInbox()
	evs := l.Pending(10)
	if len(evs) != 3 || evs[2].Action != AuditActionDiag || evs[2].ResourceID != "h1" || evs[2].Payload["sha256"] != sum.SHA256 {
		t.Fatalf("queue %+v", evs)
	}
	if es, _ := os.ReadDir(auditlog.InboxDir(state)); len(es) != 0 {
		t.Error("inbox not emptied")
	}
}

func TestSecrets(t *testing.T) {
	state, _ := fixture(t)
	got := strings.Join(Secrets(state), "\n")
	for _, s := range []string{devKey, linkPSK, realityPK, vlessUUID, keyLine, "api-secret-value", proxyPass} {
		if !strings.Contains(got, s) {
			t.Errorf("%q not among the secrets", s)
		}
	}
	if strings.Contains(got, "cp.example.com") || strings.Contains(got, "ingress-r1") {
		t.Errorf("not secrets: %s", got)
	}
}

func TestTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		b.WriteString("line\n")
	}
	os.WriteFile(p, []byte(b.String()), 0o600)
	raw, err := tail(p, 1<<20)
	if err != nil || len(splitLines(string(raw), 500)) != 500 {
		t.Fatalf("%v", err)
	}
	if got := splitLines("", 5); len(got) != 0 {
		t.Errorf("%q", got)
	}
	_ = time.Now
}

func readLines(t *testing.T, path string) []diagnose.Line {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []diagnose.Line
	for _, s := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var l diagnose.Line
		if err := json.Unmarshal([]byte(s), &l); err != nil {
			t.Fatalf("not JSON: %s", s)
		}
		out = append(out, l)
	}
	return out
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
