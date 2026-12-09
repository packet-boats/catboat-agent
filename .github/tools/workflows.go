// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	pinnedAction = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$`)
	pinnedDocker = regexp.MustCompile(`^docker://[^@\s]+@sha256:[0-9a-f]{64}$`)
	versionNote  = regexp.MustCompile(`^#\s*v?[0-9]+(\.[0-9]+)*`)
)

func runWorkflows(args []string) error {
	fs := flag.NewFlagSet("workflows", flag.ExitOnError)
	root := fs.String("root", ".", "repository root")
	fs.Parse(args)

	var files []string
	for _, pat := range []string{".github/workflows/*.yml", ".github/workflows/*.yaml",
		".github/actions/*/action.yml", ".github/actions/*/action.yaml"} {
		m, err := filepath.Glob(filepath.Join(*root, pat))
		if err != nil {
			return err
		}
		files = append(files, m...)
	}
	sort.Strings(files)
	if len(files) == 0 {
		return fmt.Errorf("no workflows under %s/.github", *root)
	}
	var f failures
	for _, file := range files {
		rel, _ := filepath.Rel(*root, file)
		checkWorkflowFile(file, rel, &f)
	}
	if err := f.err("workflow problems"); err != nil {
		return err
	}
	fmt.Printf("%d workflow files: every action pinned to a commit, checkouts keep no credentials, default permissions read-only\n", len(files))
	return nil
}

func checkWorkflowFile(path, name string, f *failures) {
	raw, err := os.ReadFile(path)
	if err != nil {
		f.add("%s: %v", name, err)
		return
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		f.add("%s: %v", name, err)
		return
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		f.add("%s: not a YAML mapping", name)
		return
	}
	top := doc.Content[0]
	if strings.HasPrefix(filepath.ToSlash(name), ".github/actions/") {
		if runs := get(top, "runs"); runs != nil {
			checkSteps(get(runs, "steps"), name, f)
		}
		return
	}

	if on := get(top, "on"); on != nil && mentions(on, "pull_request_target") {
		f.add("%s:%d: runs on pull_request_target, which gives code from forks a token that can write", name, on.Line)
	}
	perm := get(top, "permissions")
	switch {
	case perm == nil:
		f.add("%s: no top-level permissions; set them to contents: read (or {}) and grant more per job", name)
	case perm.Kind == yaml.ScalarNode:
		if perm.Value != "read-all" && perm.Value != "{}" {
			f.add("%s:%d: top-level permissions %q; use contents: read (or {}) and grant more per job", name, perm.Line, perm.Value)
		}
	case perm.Kind == yaml.MappingNode:
		for i := 0; i+1 < len(perm.Content); i += 2 {
			k, v := perm.Content[i], perm.Content[i+1]
			if v.Value != "read" && v.Value != "none" {
				f.add("%s:%d: top-level permission %s: %s; grant write access only in the job that needs it", name, v.Line, k.Value, v.Value)
			}
		}
	}

	jobs := get(top, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		job := jobs.Content[i+1]
		if u := get(job, "uses"); u != nil {
			checkUses(u, name, f)
		}
		checkSteps(get(job, "steps"), name, f)
	}
}

func checkSteps(steps *yaml.Node, name string, f *failures) {
	if steps == nil || steps.Kind != yaml.SequenceNode {
		return
	}
	for _, step := range steps.Content {
		u := get(step, "uses")
		if u == nil {
			continue
		}
		checkUses(u, name, f)
		if action, _, _ := strings.Cut(u.Value, "@"); action == "actions/checkout" {
			with := get(step, "with")
			if pc := get(with, "persist-credentials"); pc == nil || pc.Value != "false" {
				f.add("%s:%d: actions/checkout without persist-credentials: false", name, u.Line)
			}
		}
	}
}

func checkUses(u *yaml.Node, name string, f *failures) {
	v := u.Value
	switch {
	case strings.HasPrefix(v, "./"):
	case strings.HasPrefix(v, "docker://"):
		if !pinnedDocker.MatchString(v) {
			f.add("%s:%d: %s is not pinned to an image digest (@sha256:...)", name, u.Line, v)
		}
	case !pinnedAction.MatchString(v):
		f.add("%s:%d: %s is not pinned to a full commit SHA", name, u.Line, v)
	case !versionNote.MatchString(u.LineComment):
		f.add("%s:%d: %s has no version comment (such as # v4.2.2) on its line", name, u.Line, v)
	}
}

// get returns the value of key in mapping m, or nil.
func get(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// mentions reports whether an on: value names the event.
func mentions(on *yaml.Node, event string) bool {
	switch on.Kind {
	case yaml.ScalarNode:
		return on.Value == event
	case yaml.SequenceNode:
		for _, n := range on.Content {
			if n.Value == event {
				return true
			}
		}
	case yaml.MappingNode:
		return get(on, event) != nil
	}
	return false
}
