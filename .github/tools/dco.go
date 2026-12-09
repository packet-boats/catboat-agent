// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

func runDCO(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: cichecks dco BASE HEAD")
	}
	out, err := exec.Command("git", "log", "--no-merges",
		"--format=%H%x1f%an%x1f%ae%x1f%s%x1f%(trailers:key=Signed-off-by,valueonly,separator=%x1e)%x1d",
		args[0]+".."+args[1]).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf("git log %s..%s: %s", args[0], args[1], ee.Stderr)
		}
		return err
	}
	var f failures
	n, skipped := 0, 0
	for _, rec := range strings.Split(string(out), "\x1d") {
		rec = strings.TrimSpace(rec)
		if rec == "" {
			continue
		}
		n++
		parts := strings.SplitN(rec, "\x1f", 5)
		if len(parts) < 5 {
			return fmt.Errorf("unexpected git log output %q", rec)
		}
		sha, name, email, subject, trailers := parts[0], parts[1], parts[2], parts[3], parts[4]
		if strings.EqualFold(email, dependabot) {
			skipped++
			continue
		}
		if !signedOffBy(trailers, email) {
			f.add("%s %q: no Signed-off-by for its author %s <%s>; add one with git commit -s (or git rebase --signoff)",
				sha[:12], subject, name, email)
		}
	}
	if err := f.err("commits without a sign-off"); err != nil {
		return err
	}
	fmt.Printf("%d commits, each signed off by its author (Developer Certificate of Origin)", n-skipped)
	if skipped > 0 {
		fmt.Printf("; %d from Dependabot, which contributes nothing of its own, not checked", skipped)
	}
	fmt.Println()
	return nil
}

// dependabot is the author address of Dependabot's commits, which only
// move a dependency to another published version.
const dependabot = "49699333+dependabot[bot]@users.noreply.github.com"

// signedOffBy reports whether one of the Signed-off-by values (separated by
// \x1e) names email.
func signedOffBy(trailers, email string) bool {
	for _, t := range strings.Split(trailers, "\x1e") {
		t = strings.TrimSpace(t)
		i, j := strings.LastIndex(t, "<"), strings.LastIndex(t, ">")
		if i >= 0 && j > i && strings.EqualFold(strings.TrimSpace(t[i+1:j]), email) && strings.TrimSpace(t[:i]) != "" {
			return true
		}
	}
	return false
}
