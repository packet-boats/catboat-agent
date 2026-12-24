// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/packet-boats/catboat-agent/internal/clock"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
)

type countingEngine struct{ readings atomic.Int32 }

func (c *countingEngine) WithSSM(func(v singbox.View) error) error {
	c.readings.Add(1)
	return nil
}
func (c *countingEngine) Resync(context.Context) error { return nil }

// Readings go on at the interval when the Host's clock is set back or
// forward.
func TestReadingsAfterClockSteps(t *testing.T) {
	defer func(d time.Duration) { Interval = d }(Interval)
	Interval = 100 * time.Millisecond
	file := filepath.Join(t.TempDir(), "offset")
	step := func(offset string) {
		if err := os.WriteFile(file, []byte(offset), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	step("0s")
	clock.UseOffsetFile(file)
	defer clock.UseOffsetFile("")

	s, _ := newService(t)
	e := &countingEngine{}
	s.engine = e
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	for _, offset := range []string{"0s", "-1h", "48h", "-72h"} {
		step(offset)
		// The clock reads its file twice a second.
		time.Sleep(700 * time.Millisecond)
		n := e.readings.Load()
		time.Sleep(time.Second)
		if got := e.readings.Load() - n; got < 5 {
			t.Errorf("offset %s: %d readings in a second, want about 10", offset, got)
		}
	}
}
