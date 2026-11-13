// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/packet-boats/catboat-agent/diagnose"
	"github.com/packet-boats/catboat-agent/internal/control"
	"github.com/packet-boats/catboat-agent/internal/diag"
	"github.com/packet-boats/catboat-agent/internal/state"
)

// diagnoseHost writes the Host's diagnostics file and
// returns the exit status.
func diagnoseHost(ctx context.Context, dir, out string, markdown, network, showIPs bool) int {
	if out == "" {
		out = diagnose.DefaultPath("catboat-agent", time.Now())
	}
	o := diagnose.Options{Path: out, Tool: "catboat-agent diagnose", Version: version,
		Redactor: diagnose.NewRedactor(showIPs, diag.Secrets(dir))}
	if markdown {
		o.Markdown = diagnose.MarkdownPath(out)
	}
	fmt.Fprintln(os.Stderr, "Checking this Host; this takes up to two minutes.")
	sum, err := diagnose.Run(ctx, o, diag.Checks(diag.Options{StateDir: dir, Version: version, Capabilities: control.Capabilities(), Network: network}))
	if err != nil {
		fmt.Fprintln(os.Stderr, "diagnose:", err)
		if sum == nil {
			return 1
		}
	}
	if e, lerr := (&state.Dir{Path: dir}).LoadEnrollment(); lerr == nil {
		if aerr := diag.RecordAudit(dir, e.HostID, sum, network, showIPs); aerr != nil {
			fmt.Fprintln(os.Stderr, "could not record the run for the audit log:", aerr)
		}
	}
	if sum.Interrupted {
		fmt.Fprintln(os.Stderr, "Interrupted: the file has the checks that finished.")
	}
	fmt.Println(sum.Path)
	if sum.Markdown != "" {
		fmt.Println(sum.Markdown)
	}
	fmt.Fprintln(os.Stderr, "Check before sharing: redaction follows known formats and can miss something.")
	if err != nil || sum.Interrupted {
		return 1
	}
	return 0
}
