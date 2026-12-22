// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSystemctl puts a shell script in systemctl's place for the test. It
// appends its arguments to a file, one call a line, then runs the script's
// line for its first argument, and returns the file.
func fakeSystemctl(t *testing.T, disable, stop string) string {
	t.Helper()
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$*\" >> '" + calls + "'\ncase \"$1\" in\n" +
		"disable) " + disable + " ;;\nstop) " + stop + " ;;\nesac\n"
	bin := filepath.Join(dir, "systemctl")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old := systemctl
	systemctl = bin
	t.Cleanup(func() { systemctl = old })
	return calls
}

const removed = `echo "Removed '/etc/systemd/system/multi-user.target.wants/catboat-agent.service'." >&2`

func TestStopUnit(t *testing.T) {
	for _, c := range []struct {
		name, disable, stop string
		err                 []string // all in the error; none for success
		calls               string
	}{
		{
			name:    "stop queued",
			disable: removed, stop: "exit 0",
			calls: "disable catboat-agent.service\nstop --no-block catboat-agent.service\n",
		},
		{
			// F20: the stop job reaches systemctl before it exits.
			name:    "stop job ends systemctl with SIGTERM",
			disable: removed, stop: "kill -TERM $$",
			calls: "disable catboat-agent.service\nstop --no-block catboat-agent.service\n",
		},
		{
			name:    "stop job ends systemctl with SIGKILL",
			disable: removed, stop: "kill -KILL $$",
			calls: "disable catboat-agent.service\nstop --no-block catboat-agent.service\n",
		},
		{
			name:    "disable fails",
			disable: `echo "Failed to disable unit: Access denied" >&2; exit 1`, stop: "exit 0",
			err:   []string{"systemctl disable", "exit status 1", "Access denied"},
			calls: "disable catboat-agent.service\n",
		},
		{
			name:    "stop fails",
			disable: removed, stop: `echo "Failed to stop catboat-agent.service: Access denied" >&2; exit 4`,
			err:   []string{"systemctl stop", "exit status 4", "Access denied"},
			calls: "disable catboat-agent.service\nstop --no-block catboat-agent.service\n",
		},
		{
			name:    "stop ends by another signal",
			disable: removed, stop: "kill -SEGV $$",
			err:   []string{"systemctl stop", "segmentation fault"},
			calls: "disable catboat-agent.service\nstop --no-block catboat-agent.service\n",
		},
		{
			name:    "stop fails without output",
			disable: "exit 0", stop: "exit 1",
			err:   []string{"systemctl stop: exit status 1"},
			calls: "disable catboat-agent.service\nstop --no-block catboat-agent.service\n",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := fakeSystemctl(t, c.disable, c.stop)
			err := stopUnit("catboat-agent.service")
			switch {
			case len(c.err) == 0 && err != nil:
				t.Errorf("stopUnit: %v, want success", err)
			case len(c.err) > 0 && err == nil:
				t.Errorf("stopUnit succeeded, want an error with %q", c.err)
			case err != nil:
				for _, s := range c.err {
					if !strings.Contains(err.Error(), s) {
						t.Errorf("stopUnit: %v, want %q in it", err, s)
					}
				}
				if strings.Contains(err.Error(), "Removed") {
					t.Errorf("stopUnit: %v quotes the disable's report", err)
				}
			}
			got, _ := os.ReadFile(calls)
			if string(got) != c.calls {
				t.Errorf("systemctl calls:\n%s\nwant:\n%s", got, c.calls)
			}
		})
	}
}
