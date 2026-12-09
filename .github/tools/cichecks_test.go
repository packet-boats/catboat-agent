// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeWorkflow(t *testing.T, body string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ci.yml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func workflowProblems(t *testing.T, body string) []string {
	t.Helper()
	root := writeWorkflow(t, body)
	var f failures
	checkWorkflowFile(filepath.Join(root, ".github/workflows/ci.yml"), ".github/workflows/ci.yml", &f)
	return f
}

const pinned = `name: ci
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-24.04
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - uses: actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5.6.0
      - uses: ./.github/actions/local
      - uses: docker://alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1
      - run: go test ./...
  reuse:
    uses: packet-boats/.github/.github/workflows/x.yml@0123456789abcdef0123456789abcdef01234567 # v1
`

func TestWorkflowsPinned(t *testing.T) {
	if p := workflowProblems(t, pinned); len(p) != 0 {
		t.Fatalf("problems in a pinned workflow: %q", p)
	}
}

func TestWorkflowsProblems(t *testing.T) {
	cases := []struct{ name, from, to, want string }{
		{"tag", "actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5.6.0", "actions/setup-go@v5", "not pinned to a full commit SHA"},
		{"branch", "actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5.6.0", "actions/setup-go@main", "not pinned"},
		{"short sha", "actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5.6.0", "actions/setup-go@40f1582", "not pinned"},
		{"no comment", "actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5.6.0", "actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff", "no version comment"},
		{"docker tag", "alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1", "alpine:3.22", "image digest"},
		{"credentials kept", "persist-credentials: false", "persist-credentials: true", "persist-credentials: false"},
		{"credentials default", "        with:\n          persist-credentials: false\n", "", "persist-credentials: false"},
		{"write default", "permissions:\n  contents: read\njobs:", "permissions:\n  contents: write\njobs:", "top-level permission contents: write"},
		{"write-all", "permissions:\n  contents: read\njobs:", "permissions: write-all\njobs:", "top-level permissions"},
		{"no permissions", "permissions:\n  contents: read\njobs:", "jobs:", "no top-level permissions"},
		{"pull_request_target", "on: [push, pull_request]", "on:\n  pull_request_target:", "pull_request_target"},
		{"reusable by tag", "x.yml@0123456789abcdef0123456789abcdef01234567 # v1", "x.yml@v1", "not pinned"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body := strings.Replace(pinned, c.from, c.to, 1)
			if body == pinned {
				t.Fatal("the case changes nothing")
			}
			p := workflowProblems(t, body)
			if len(p) != 1 || !strings.Contains(p[0], c.want) {
				t.Fatalf("want one problem with %q, got %q", c.want, p)
			}
		})
	}
}

func TestWorkflowsEmptyPermissions(t *testing.T) {
	body := strings.Replace(pinned, "permissions:\n  contents: read\njobs:", "permissions: {}\njobs:", 1)
	if p := workflowProblems(t, body); len(p) != 0 {
		t.Fatalf("permissions: {} refused: %q", p)
	}
}

func TestPolicyDenied(t *testing.T) {
	pol := &policy{DenyLicenses: []string{"GPL-*", "LGPL-*", "AGPL-*", "SSPL-1.0"}}
	for id, want := range map[string]bool{
		"GPL-3.0": true, "GPL-2.0-or-later": true, "LGPL-2.1": true, "AGPL-3.0": true, "SSPL-1.0": true,
		"MIT": false, "Apache-2.0": false, "BSD-3-Clause": false, "MPL-2.0": false, "SSPL-1.1": false,
	} {
		if got := pol.denied(id); got != want {
			t.Errorf("denied(%s) = %v, want %v", id, got, want)
		}
	}
}

func TestPolicyAllowed(t *testing.T) {
	pol := &policy{DenyLicenses: []string{"GPL-2.0-only"}, AllowLicenses: []string{"MIT", "Apache-2.0", "GPL-*"}}
	for id, want := range map[string]bool{
		"MIT": false, "Apache-2.0": false, "GPL-3.0-or-later": false,
		"GPL-2.0-only": true, "CDDL-1.0": true, "BSD-4-Clause": true,
	} {
		if got := pol.denied(id); got != want {
			t.Errorf("denied(%s) = %v, want %v", id, got, want)
		}
	}
}

func TestSPDXAllowed(t *testing.T) {
	pol := &policy{DenyLicenses: []string{"GPL-*", "LGPL-*", "AGPL-*"}}
	for expr, want := range map[string]bool{
		"MIT":                                       true,
		"(MIT OR GPL-3.0-or-later)":                 true,
		"GPL-3.0-only":                              false,
		"MIT AND LGPL-2.1-only":                     false,
		"(MIT AND BSD-3-Clause) OR GPL-2.0":         true,
		"Apache-2.0 WITH LLVM-exception":            true,
		"GPL-2.0-only WITH Classpath-exception-2.0": false,
		"(GPL-2.0 OR AGPL-3.0)":                     false,
	} {
		got, err := spdxAllowed(expr, pol)
		if err != nil || got != want {
			t.Errorf("spdxAllowed(%q) = %v, %v; want %v", expr, got, err, want)
		}
	}
	for _, bad := range []string{"SEE LICENSE IN LICENSE.txt", "UNLICENSED", "(MIT", "MIT OR", "LicenseRef-Foo"} {
		if _, err := spdxAllowed(bad, pol); err == nil {
			t.Errorf("spdxAllowed(%q) accepted", bad)
		}
	}
}

func TestLicenseFilesNearest(t *testing.T) {
	mod := t.TempDir()
	sub := filepath.Join(mod, "third_party", "x")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(mod, "LICENSE"), []byte("root"), 0o644)
	os.WriteFile(filepath.Join(mod, "NOTICE"), []byte("notice"), 0o644)
	os.WriteFile(filepath.Join(sub, "COPYING"), []byte("sub"), 0o644)
	cache := map[string][]string{}
	if got := base(licenseFiles(sub, mod, cache)); strings.Join(got, ",") != "COPYING" {
		t.Errorf("package with its own license: %v", got)
	}
	if got := base(licenseFiles(filepath.Join(mod, "third_party"), mod, cache)); strings.Join(got, ",") != "LICENSE,NOTICE" {
		t.Errorf("package under the module root: %v", got)
	}
}

func TestClassify(t *testing.T) {
	dir := t.TempDir()
	mit := filepath.Join(dir, "LICENSE")
	os.WriteFile(mit, []byte(`MIT License

Copyright (c) 2026 Someone

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`), 0o644)
	if got := classify(mit); strings.Join(got, ",") != "MIT" {
		t.Errorf("classify MIT = %v", got)
	}
	none := filepath.Join(dir, "LICENSE.other")
	os.WriteFile(none, []byte("All rights reserved."), 0o644)
	if got := classify(none); len(got) != 0 {
		t.Errorf("classify unknown = %v", got)
	}
}

func TestJudge(t *testing.T) {
	pol := &policy{DenyLicenses: []string{"GPL-*"}}
	var f failures
	judge(&found{name: "a", ids: []string{"MIT"}}, pol, &f)
	judge(&found{name: "b", ids: []string{"GPL-3.0"}}, pol, &f)
	judge(&found{name: "c"}, pol, &f)
	judge(&found{name: "d", exception: &exception{License: "MIT", Reason: "dual"}}, pol, &f)
	judge(&found{name: "e", exception: &exception{License: "GPL-2.0", Reason: "no"}}, pol, &f)
	if len(f) != 3 || !strings.Contains(f[0], "b ") || !strings.Contains(f[1], "c ") || !strings.Contains(f[2], "e ") {
		t.Fatalf("judge: %q", f)
	}
}

func TestDCO(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	git := func(env []string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
			"GIT_COMMITTER_NAME=C", "GIT_COMMITTER_EMAIL=c@example.com")
		cmd.Env = append(cmd.Env, env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	author := []string{"GIT_AUTHOR_NAME=Ann", "GIT_AUTHOR_EMAIL=ann@example.com"}
	git(nil, "init", "-q")
	git(author, "commit", "-q", "--allow-empty", "-m", "base")
	base := git(nil, "rev-parse", "HEAD")
	git(author, "commit", "-q", "--allow-empty", "-m", "signed\n\nSigned-off-by: Ann <ANN@example.com>")
	head := git(nil, "rev-parse", "HEAD")

	t.Chdir(dir)
	if err := runDCO([]string{base, head}); err != nil {
		t.Fatalf("signed commit refused: %v", err)
	}
	git([]string{"GIT_AUTHOR_NAME=dependabot[bot]", "GIT_AUTHOR_EMAIL=" + dependabot}, "commit", "-q", "--allow-empty", "-m", "Bump an action")
	if err := runDCO([]string{base, git(nil, "rev-parse", "HEAD")}); err != nil {
		t.Fatalf("Dependabot's commit refused: %v", err)
	}
	git(author, "commit", "-q", "--allow-empty", "-m", "someone else\n\nSigned-off-by: Bob <bob@example.com>")
	git(author, "commit", "-q", "--allow-empty", "-m", "unsigned")
	if err := runDCO([]string{base, git(nil, "rev-parse", "HEAD")}); err == nil || !strings.Contains(err.Error(), "2 commits") {
		t.Fatalf("want 2 commits refused, got %v", err)
	}
}

func TestNotices(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mit := "MIT License\r\n\r\nCopyright (c) A\r\n"
	all := []*found{
		{name: "example.com/a", version: "v1.0.0", ids: []string{"MIT"}, inBinary: true, files: []string{write("a/LICENSE", mit)}},
		{name: "example.com/b", version: "v2.0.0", ids: []string{"MIT"}, inBinary: true, files: []string{write("b/LICENSE.txt", mit+"\n")}},
		{name: "example.com/test-only", version: "v1.0.0", ids: []string{"MIT"}, files: []string{write("t/LICENSE", "x")}},
		{name: "npm:c", version: "1.0.0", ids: []string{"ISC"}, inBinary: true, files: []string{write("c/LICENSE", "ISC License\n")}},
	}
	out, err := noticesText("T", all)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{
		"T\n\n",
		"example.com/a v1.0.0\nLicense: MIT\n",
		"--- LICENSE\n\nMIT License\n\nCopyright (c) A\n",
		"--- LICENSE.txt\n\nThe same text as example.com/a LICENSE above.\n",
		"\nc 1.0.0\nLicense: ISC\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("notices lack %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "test-only") || strings.Contains(s, "\r") {
		t.Errorf("notices hold a test-only module or a CR:\n%s", s)
	}
	all[0].files = nil
	if _, err := noticesText("T", all); err == nil {
		t.Error("a module without a license file was written")
	}
	all[0].exception = &exception{License: "MIT", Files: []string{write("policy/a/LICENSE", "MIT License\n\nCopyright (c) A2\n")}}
	out, err = noticesText("T", all)
	if err != nil || !strings.Contains(string(out), "Copyright (c) A2") {
		t.Errorf("the exception's file is not in the notices: %v\n%s", err, out)
	}
}
