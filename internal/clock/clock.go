// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package clock is the time the Agent's metering and enforcement run on:
// budget validity, expiry and day and period boundaries. TLS and timeouts use
// the real clock.
//
// For lab tests only, catboat-agent run --dev-clock-file points at a file
// that holds an offset such as "+26h"; Now then returns the real time plus
// that offset, so a lab can cross a period boundary or outlive a budget slice
// without waiting. Releases never set it.
package clock

import (
	"os"
	"strings"
	"sync"
	"time"
)

var (
	mu     sync.Mutex
	file   string
	offset time.Duration
	readAt time.Time
)

// UseOffsetFile enables the development clock.
func UseOffsetFile(path string) {
	mu.Lock()
	defer mu.Unlock()
	file = path
	readAt = time.Time{}
}

// Now returns the current time, shifted by the development offset if one is
// set.
func Now() time.Time {
	mu.Lock()
	defer mu.Unlock()
	if file == "" {
		return time.Now()
	}
	if time.Since(readAt) > 500*time.Millisecond {
		readAt = time.Now()
		if b, err := os.ReadFile(file); err == nil {
			if d, err := time.ParseDuration(strings.TrimPrefix(strings.TrimSpace(string(b)), "+")); err == nil {
				offset = d
			}
		}
	}
	return time.Now().Add(offset)
}

// Dev reports whether the development clock is on.
func Dev() bool {
	mu.Lock()
	defer mu.Unlock()
	return file != ""
}
