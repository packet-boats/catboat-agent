// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package diagnose writes a diagnostics file: the results of read-only
// checks, redacted, for an operator to look over and share when they ask
// for help. catboat-agent diagnose and catboat-server diagnose both use it.
//
// The file is JSON Lines. It is created new with mode 0600, never over an
// existing file or through a symbolic link. The first line is a header
// that says redaction is best effort; each check adds a line, flushed to
// disk, so an interrupted run leaves the checks it finished; the last line
// is a summary, or "interrupted". Every check has a time limit, and so has
// the run; a check that runs out of time is unknown, never a success.
package diagnose

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

// Status is a check's result.
type Status string

const (
	Success     Status = "success"
	Failure     Status = "failure"
	Skipped     Status = "skipped"     // not run, such as a network check without --network
	Unsupported Status = "unsupported" // this system or release can't tell
	Unknown     Status = "unknown"     // the check could not decide, or ran out of time
)

// Statuses in the order a summary lists them.
var Statuses = []Status{Success, Failure, Unknown, Unsupported, Skipped}

// Codes of results the runner sets itself.
const (
	CodeTimeout    = "timeout"     // the check ran out of time
	CodeRunTimeout = "run_timeout" // the run ran out of time before the check
	CodePanic      = "check_panicked"
)

// Notice heads every file and summary.
const Notice = "Redaction follows known formats and cannot promise to remove everything sensitive. Check this file before you share it."

// Outcome is what a check found. Detail is any value that encodes as
// JSON; it is redacted before it is written.
type Outcome struct {
	Status Status
	Code   string
	Detail any
}

// Check is one read-only look at the system.
type Check struct {
	Name string
	// Scope says what the check looks at, such as "this Host" or "the
	// Agent's state directory".
	Scope string
	Run   func(ctx context.Context) Outcome
}

// Line is one line of the file.
type Line struct {
	Type       string     `json:"type"` // header, check, summary or interrupted
	Check      string     `json:"check,omitempty"`
	Status     Status     `json:"status,omitempty"`
	Code       string     `json:"code,omitempty"`
	Scope      string     `json:"scope,omitempty"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	Detail     any        `json:"detail,omitempty"`

	// The header's.
	Tool      string     `json:"tool,omitempty"`
	Version   string     `json:"version,omitempty"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
	Notice    string     `json:"notice,omitempty"`
	ShowIPs   *bool      `json:"show_ips,omitempty"`

	// The summary's.
	Counts map[Status]int `json:"counts,omitempty"`
}

// Options control a run.
type Options struct {
	// Path is the file to create. It must not exist.
	Path string
	// Markdown, when set, is a second file to create with a Markdown
	// summary of the same, redacted, results.
	Markdown string
	Tool     string // e.g. "catboat-agent diagnose"
	Version  string
	// Redactor redacts every value written; nil is NewRedactor(false, nil).
	Redactor *Redactor
	// CheckTimeout and Timeout bound each check and the run; zero is 15
	// seconds and 120 seconds.
	CheckTimeout time.Duration
	Timeout      time.Duration
	Now          func() time.Time
}

// Summary is what a run wrote.
type Summary struct {
	Path        string
	Markdown    string
	Counts      map[Status]int
	Interrupted bool
	// SHA256 is the file's digest, for the audit record.
	SHA256 string
}

// Create opens a new file for writing with mode 0600: never an existing
// file, and never through a symbolic link.
func Create(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("%s already exists; choose another path", path)
		}
		return nil, err
	}
	// The umask can only narrow 0600; a file created by another user's
	// process in a shared directory is refused above.
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	return f, nil
}

type writer struct {
	f   *os.File
	err error
}

func (w *writer) line(l Line) {
	if w.err != nil {
		return
	}
	b, err := json.Marshal(l)
	if err != nil {
		b, _ = json.Marshal(Line{Type: l.Type, Check: l.Check, Status: Unknown, Code: "unencodable", Scope: l.Scope, ObservedAt: l.ObservedAt})
	}
	if _, err := w.f.Write(append(b, '\n')); err != nil {
		w.err = err
		return
	}
	w.err = w.f.Sync()
}

// Run runs the checks in order and writes the file. A cancelled ctx, such
// as on SIGINT, stops the run: the file ends with an "interrupted" line.
func Run(ctx context.Context, o Options, checks []Check) (*Summary, error) {
	if o.CheckTimeout <= 0 {
		o.CheckTimeout = 15 * time.Second
	}
	if o.Timeout <= 0 {
		o.Timeout = 120 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	r := o.Redactor
	if r == nil {
		r = NewRedactor(false, nil)
	}
	f, err := Create(o.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var md *os.File
	if o.Markdown != "" {
		if md, err = Create(o.Markdown); err != nil {
			f.Close()
			os.Remove(o.Path)
			return nil, err
		}
		defer md.Close()
	}
	w := &writer{f: f}
	created := o.Now().UTC()
	show := r.ShowIPs
	head := Line{Type: "header", Tool: o.Tool, Version: o.Version, CreatedAt: &created, Notice: Notice, ShowIPs: &show}
	w.line(head)

	runCtx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	sum := &Summary{Path: o.Path, Markdown: o.Markdown, Counts: map[Status]int{}}
	var done []Line
	for _, c := range checks {
		if ctx.Err() != nil {
			sum.Interrupted = true
			break
		}
		var out Outcome
		if runCtx.Err() != nil {
			out = Outcome{Status: Unknown, Code: CodeRunTimeout, Detail: fmt.Sprintf("the run's %s limit was reached before this check", o.Timeout)}
		} else {
			out = runOne(runCtx, c, o.CheckTimeout)
			if ctx.Err() != nil {
				sum.Interrupted = true
				break
			}
		}
		if out.Status == "" {
			out.Status = Unknown
		}
		at := o.Now().UTC()
		l := Line{Type: "check", Check: c.Name, Status: out.Status, Code: out.Code, Scope: c.Scope, ObservedAt: &at, Detail: r.Value(out.Detail)}
		w.line(l)
		done = append(done, l)
		sum.Counts[out.Status]++
	}
	if sum.Interrupted {
		w.line(Line{Type: "interrupted"})
	} else {
		w.line(Line{Type: "summary", Counts: sum.Counts})
	}
	if w.err != nil {
		return sum, w.err
	}
	if md != nil {
		if err := writeMarkdown(md, head, done, sum); err != nil {
			return sum, err
		}
		if err := md.Sync(); err != nil {
			return sum, err
		}
	}
	h := sha256.New()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return sum, err
	}
	if _, err := io.Copy(h, f); err != nil {
		return sum, err
	}
	sum.SHA256 = hex.EncodeToString(h.Sum(nil))
	return sum, nil
}

// runOne runs a check with its own time limit. A check that does not
// return in time is left running and recorded as unknown.
func runOne(ctx context.Context, c Check, limit time.Duration) Outcome {
	cctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	ch := make(chan Outcome, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				ch <- Outcome{Status: Unknown, Code: CodePanic, Detail: fmt.Sprint(p)}
			}
		}()
		ch <- c.Run(cctx)
	}()
	select {
	case out := <-ch:
		if cctx.Err() != nil && out.Status == Success {
			// Finished as its time ran out: it may have been cut short.
			return Outcome{Status: Unknown, Code: CodeTimeout, Detail: out.Detail}
		}
		return out
	case <-cctx.Done():
		if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Outcome{Status: Unknown, Code: "interrupted"}
		}
		return Outcome{Status: Unknown, Code: CodeTimeout, Detail: fmt.Sprintf("no result within %s", limit)}
	}
}

// Fail is a failure with an error code and the error, redacted later.
func Fail(code string, err error) Outcome {
	o := Outcome{Status: Failure, Code: code}
	if err != nil {
		o.Detail = map[string]any{"error": err.Error()}
	}
	return o
}

// Unknownf is an unknown result with a code and a reason.
func Unknownf(code, format string, args ...any) Outcome {
	return Outcome{Status: Unknown, Code: code, Detail: map[string]any{"reason": fmt.Sprintf(format, args...)}}
}

// OK is a success with detail.
func OK(detail any) Outcome { return Outcome{Status: Success, Detail: detail} }

// DefaultPath is a file name in dir for a run now: the tool's name, the
// time and the extension .jsonl.
func DefaultPath(tool string, now time.Time) string {
	return fmt.Sprintf("%s-diagnose-%s.jsonl", strings.ReplaceAll(tool, " ", "-"), now.UTC().Format("20060102T150405Z"))
}

// MarkdownPath is the summary's path next to a file's: .jsonl replaced
// with .md.
func MarkdownPath(path string) string {
	return strings.TrimSuffix(path, ".jsonl") + ".md"
}
