package main

import (
	"strings"
	"testing"
)

// The removed Host's note names the Agent by its full path, which a root
// shell from sudo -i on Rocky Linux and AlmaLinux finds.
func TestRemovedNote(t *testing.T) {
	if !strings.Contains(removedNote, "run /usr/local/bin/catboat-agent uninstall as root") {
		t.Fatalf("removedNote = %q", removedNote)
	}
}
