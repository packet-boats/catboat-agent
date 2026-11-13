// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package diagnose

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// writeMarkdown writes the summary: the notice, a table of the checks and
// each check's detail in a code block.
func writeMarkdown(out io.Writer, head Line, lines []Line, sum *Summary) error {
	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "# %s\n\n", Cell(head.Tool))
	fmt.Fprintf(w, "> %s\n\n", Cell(Notice))
	if head.CreatedAt != nil {
		fmt.Fprintf(w, "Created %s", head.CreatedAt.Format(time.RFC3339))
	}
	if head.Version != "" {
		fmt.Fprintf(w, " by version %s", Cell(head.Version))
	}
	fmt.Fprint(w, ".")
	if sum.Interrupted {
		fmt.Fprint(w, " **The run was interrupted**: only the checks below finished.")
	}
	fmt.Fprint(w, "\n\n| Check | Result | Code | Scope |\n| --- | --- | --- | --- |\n")
	for _, l := range lines {
		fmt.Fprintf(w, "| %s | %s | %s | %s |\n", Cell(l.Check), Cell(string(l.Status)), Cell(l.Code), Cell(l.Scope))
	}
	var counts []string
	for _, s := range Statuses {
		if n := sum.Counts[s]; n > 0 {
			counts = append(counts, fmt.Sprintf("%d %s", n, s))
		}
	}
	if len(counts) > 0 {
		fmt.Fprintf(w, "\n%s.\n", strings.Join(counts, ", "))
	}
	for _, l := range lines {
		if l.Detail == nil {
			continue
		}
		var body string
		if s, ok := l.Detail.(string); ok {
			body = s
		} else {
			b, err := json.MarshalIndent(l.Detail, "", "  ")
			if err != nil {
				continue
			}
			body = string(b)
		}
		fmt.Fprintf(w, "\n## %s\n\n", Cell(l.Check))
		fence := Fence(body)
		fmt.Fprintf(w, "%s\n%s\n%s\n", fence, strings.TrimRight(body, "\n"), fence)
	}
	return w.Flush()
}

// Cell escapes text for one cell of a Markdown table, or one line of
// Markdown: pipes, backticks, backslashes and HTML can't change the
// layout, and line breaks become spaces.
func Cell(s string) string {
	r := strings.NewReplacer(`\`, `\\`, "|", `\|`, "`", "\\`", "<", "&lt;", ">", "&gt;", "*", `\*`, "_", `\_`,
		"[", `\[`, "]", `\]`, "\r\n", " ", "\n", " ", "\r", " ")
	return r.Replace(s)
}

// Fence is a code fence longer than any run of backticks in body, so the
// body can't close it.
func Fence(body string) string {
	longest, run := 0, 0
	for _, c := range body {
		if c == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	return strings.Repeat("`", max(3, longest+1))
}
