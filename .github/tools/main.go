// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Command cichecks holds the repository checks that CI runs:
//
//	cichecks workflows [-root DIR]
//	    Fails unless every third-party action is pinned to a full commit
//	    SHA with its version in a comment, every actions/checkout sets
//	    persist-credentials: false, every workflow's default permissions
//	    grant no write access, and no workflow runs on pull_request_target.
//
//	cichecks licenses -policy FILE [-dir DIR] [-tags TAGS] [-goos LIST] [-bin PKGS]
//	                  [-test=false] [-npm LOCKFILE]... [-title LINE]
//	                  [-notices FILE] [-check-notices FILE]
//	    Lists the license of every Go module whose packages are built into
//	    the binaries (PKGS, default ./cmd/...) or, unless -test=false, into
//	    any package of DIR or its tests, and of every npm package a lockfile
//	    installs for production, and fails on a license or module the policy
//	    denies, or on one it cannot recognise. -notices writes the license
//	    texts of the Go modules built into the binaries and of the npm
//	    packages as a third-party notices file; -check-notices fails when
//	    that file is not what would be written.
//
//	cichecks dco BASE HEAD
//	    Fails unless every commit in BASE..HEAD other than a merge or one of
//	    Dependabot's carries a Signed-off-by trailer with its author's email
//	    address.
//
// It is its own Go module so that it adds nothing to the repository's
// dependencies; build it with GOWORK=off.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "workflows":
		err = runWorkflows(os.Args[2:])
	case "licenses":
		err = runLicenses(os.Args[2:])
	case "dco":
		err = runDCO(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cichecks:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: cichecks workflows|licenses|dco ...")
	os.Exit(2)
}

// failures collects the problems a check finds, so that one run reports all
// of them.
type failures []string

func (f *failures) add(format string, args ...any) { *f = append(*f, fmt.Sprintf(format, args...)) }

func (f failures) err(what string) error {
	if len(f) == 0 {
		return nil
	}
	for _, s := range f {
		fmt.Fprintln(os.Stderr, s)
	}
	return fmt.Errorf("%d %s", len(f), what)
}
