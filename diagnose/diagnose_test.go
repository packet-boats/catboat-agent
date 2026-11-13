// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package diagnose

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readLines(t *testing.T, path string) []Line {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Line
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var l Line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatalf("line %d is not JSON: %v: %s", len(out)+1, err, sc.Text())
		}
		out = append(out, l)
	}
	return out
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "d.jsonl")
	checks := []Check{
		{Name: "ok", Scope: "test", Run: func(context.Context) Outcome { return OK(map[string]any{"n": 1}) }},
		{Name: "fails", Scope: "test", Run: func(context.Context) Outcome { return Fail("broken", os.ErrNotExist) }},
		{Name: "hangs", Scope: "test", Run: func(ctx context.Context) Outcome { select {} }},
		{Name: "panics", Scope: "test", Run: func(context.Context) Outcome { panic("boom") }},
		{Name: "empty", Scope: "test", Run: func(context.Context) Outcome { return Outcome{} }},
	}
	start := time.Now()
	sum, err := Run(context.Background(), Options{Path: path, Markdown: MarkdownPath(path), Tool: "test diagnose", Version: "1",
		CheckTimeout: 200 * time.Millisecond}, checks)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("the hung check held the run for %s", time.Since(start))
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
	if fi, err := os.Stat(sum.Markdown); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("markdown mode %v, %v", fi.Mode(), err)
	}
	lines := readLines(t, path)
	if len(lines) != len(checks)+2 || lines[0].Type != "header" || lines[0].Notice != Notice || lines[len(lines)-1].Type != "summary" {
		t.Fatalf("lines %+v", lines)
	}
	want := map[string][2]string{"ok": {"success", ""}, "fails": {"failure", "broken"}, "hangs": {"unknown", CodeTimeout},
		"panics": {"unknown", CodePanic}, "empty": {"unknown", ""}}
	for _, l := range lines[1 : len(lines)-1] {
		if w := want[l.Check]; string(l.Status) != w[0] || l.Code != w[1] || l.ObservedAt == nil || l.Scope != "test" {
			t.Errorf("%s: %s %q, want %v", l.Check, l.Status, l.Code, w)
		}
	}
	b, _ := os.ReadFile(path)
	if s := sha256.Sum256(b); hex.EncodeToString(s[:]) != sum.SHA256 {
		t.Error("summary digest is not the file's")
	}

	// Never over an existing file or through a symbolic link, and the
	// existing file is left as it was.
	if _, err := Run(context.Background(), Options{Path: path}, checks[:1]); err == nil {
		t.Error("ran over an existing file")
	}
	if b2, _ := os.ReadFile(path); string(b2) != string(b) {
		t.Error("existing file changed")
	}
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("keep"), 0o644)
	link := filepath.Join(dir, "link.jsonl")
	os.Symlink(target, link)
	if _, err := Run(context.Background(), Options{Path: link}, checks[:1]); err == nil {
		t.Error("ran through a symbolic link")
	}
	dangling := filepath.Join(dir, "dangling.jsonl")
	os.Symlink(filepath.Join(dir, "nowhere"), dangling)
	if _, err := Run(context.Background(), Options{Path: dangling}, checks[:1]); err == nil {
		t.Error("ran through a dangling symbolic link")
	}
	if _, err := os.Stat(filepath.Join(dir, "nowhere")); err == nil {
		t.Error("created the link's target")
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Error("link target changed")
	}
}

func TestRunTimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	hang := Check{Name: "hangs", Run: func(ctx context.Context) Outcome { <-ctx.Done(); time.Sleep(10 * time.Millisecond); return OK(nil) }}
	sum, err := Run(context.Background(), Options{Path: path, CheckTimeout: 150 * time.Millisecond, Timeout: 250 * time.Millisecond},
		[]Check{hang, hang, hang, hang})
	if err != nil {
		t.Fatal(err)
	}
	lines := readLines(t, path)
	codes := []string{}
	for _, l := range lines[1 : len(lines)-1] {
		codes = append(codes, l.Code)
		if l.Status != Unknown {
			t.Errorf("%s is %s", l.Check, l.Status)
		}
	}
	if strings.Join(codes, ",") != "timeout,timeout,run_timeout,run_timeout" {
		t.Errorf("codes %v", codes)
	}
	if sum.Counts[Unknown] != 4 {
		t.Errorf("counts %v", sum.Counts)
	}
}

func TestRunInterrupted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	checks := []Check{
		{Name: "first", Run: func(context.Context) Outcome { return OK("done") }},
		{Name: "interrupted", Run: func(c context.Context) Outcome { cancel(); <-c.Done(); return Unknownf("x", "cut") }},
		{Name: "never", Run: func(context.Context) Outcome { t.Error("ran after the interrupt"); return OK(nil) }},
	}
	sum, err := Run(ctx, Options{Path: path, Markdown: MarkdownPath(path)}, checks)
	if err != nil {
		t.Fatal(err)
	}
	lines := readLines(t, path)
	if !sum.Interrupted || len(lines) != 3 || lines[1].Check != "first" || lines[2].Type != "interrupted" {
		t.Fatalf("interrupted %v, lines %+v", sum.Interrupted, lines)
	}
	md, _ := os.ReadFile(MarkdownPath(path))
	if !strings.Contains(string(md), "interrupted") {
		t.Error("summary does not say the run was interrupted")
	}
}

func TestRedactor(t *testing.T) {
	const (
		devKey   = "q8Z1pD2kL0vB9nX4mC7sR5tY3wE6uI1o"
		linkPSK  = "lnk-SECRET-psk-value"
		subToken = "sUb7Kx2Pq9Lm4Vn8Rt1Zw6Yc3Hd5Jf0G"
	)
	r := NewRedactor(false, []string{devKey, linkPSK, "short"})
	in := strings.Join([]string{
		"device key " + devKey + " and its base64 " + base64.StdEncoding.EncodeToString([]byte(devKey)),
		"link psk=" + linkPSK + " b64 " + base64.RawURLEncoding.EncodeToString([]byte(linkPSK)),
		"GET https://user:pw@sub.example.com/s/" + subToken + "?password=hunter2&x=1#frag done.",
		`level=INFO msg=req Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def token=abc123 "secret":"s3cr3t"`,
		"from 203.0.113.7 and 203.0.113.8, again 203.0.113.7 and 2001:db8::1 and [2001:db8::1]:443; local 127.0.0.1 ::1",
		"unrelated x9F2kQ7mZ1vR8pL3tW6yB0nC5hJ4gD2s end, a short word",
		"path /var/lib/catboat-agent/releases/12/config.json digest " + strings.Repeat("ab", 32) + " id 3f0c9c1e-6a1b-4c55-9f4e-2d7b8a0c1e42 at 08:00:00 version 1.14.4",
	}, "\n")
	out := r.String(in)
	for _, secret := range []string{devKey, base64.StdEncoding.EncodeToString([]byte(devKey)), linkPSK,
		base64.RawURLEncoding.EncodeToString([]byte(linkPSK)), subToken, "hunter2", "user:pw", "frag", "eyJhbGciOiJIUzI1NiJ9",
		"abc123", "s3cr3t", "203.0.113.7", "2001:db8::1", "x9F2kQ7mZ1vR8pL3tW6yB0nC5hJ4gD2s"} {
		if strings.Contains(out, secret) {
			t.Errorf("%q survived:\n%s", secret, out)
		}
	}
	for _, kept := range []string{"https://sub.example.com/s/[REDACTED] done.", "[IP-1] and [IP-2], again [IP-1] and [IP-3] and [[IP-3]]:443",
		"127.0.0.1 ::1", "/var/lib/catboat-agent/releases/12/config.json", strings.Repeat("ab", 32),
		"3f0c9c1e-6a1b-4c55-9f4e-2d7b8a0c1e42", "08:00:00", "1.14.4", "a short word", "psk=[REDACTED] b64"} {
		if !strings.Contains(out, kept) {
			t.Errorf("%q missing:\n%s", kept, out)
		}
	}

	// Subscribers' names and emails as their IDs, and other emails.
	r.AddNames(map[string]string{"alice.w@example.com": "subscriber:1f", "Alice Wong": "subscriber:1f", "张三丰": "subscriber:2e", "bob": "subscriber:3d", "al": "x"})
	got := r.String(`quota for "Alice Wong" <alice.w@example.com> mailed ops@example.org; 订阅用户张三丰的额度; bob, bobcat and al`)
	if want := `quota for "subscriber:1f" <subscriber:1f> mailed [EMAIL]; 订阅用户subscriber:2e的额度; subscriber:3d, bobcat and al`; got != want {
		t.Errorf("names:\n got %s\nwant %s", got, want)
	}

	// The same numbering across values, and keys that name secrets.
	v := r.Value(map[string]any{"server": "203.0.113.8:8444", "api_secret": "abc", "nested": []any{map[string]any{"password": "x", "count": 3}},
		"subscription_url": "https://sub.example.com/s/x", "private_key_present": true, "name": "vps-a"}).(map[string]any)
	b, _ := json.Marshal(v)
	if got := string(b); got != `{"api_secret":"[REDACTED]","name":"vps-a","nested":[{"count":3,"password":"[REDACTED]"}],"private_key_present":true,"server":"[IP-2]:8444","subscription_url":"[REDACTED]"}` {
		t.Errorf("value %s", got)
	}

	show := NewRedactor(true, nil)
	if got := show.String("from 203.0.113.7"); got != "from 203.0.113.7" {
		t.Errorf("--show-ips: %s", got)
	}
}

func TestMarkdown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	log := "line with | pipe and ``` fence and ```` longer\n<script>"
	_, err := Run(context.Background(), Options{Path: path, Markdown: MarkdownPath(path), Tool: "t"}, []Check{
		{Name: "log|name", Scope: "a `b` c", Run: func(context.Context) Outcome { return OK(log) }},
	})
	if err != nil {
		t.Fatal(err)
	}
	md, _ := os.ReadFile(MarkdownPath(path))
	s := string(md)
	if !strings.Contains(s, "| log\\|name | success |  | a \\`b\\` c |") {
		t.Errorf("table row not escaped:\n%s", s)
	}
	if !strings.Contains(s, "`````\nline with | pipe") || !strings.HasSuffix(strings.TrimSpace(s), "`````") {
		t.Errorf("fence not longer than the content's backticks:\n%s", s)
	}
	if !strings.Contains(s, Notice[:20]) {
		t.Error("no notice")
	}
}
