// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/packet-boats/catboat-agent/internal/portowner"
	"github.com/packet-boats/catboat-agent/internal/state"
)

// A take-over lets a release listen on ports that a systemd service holds,
// such as the proxy server a Host ran before Catboat, when the operator
// confirmed that service for the deployment. Prepare accepts the ports that
// service holds, and only if it holds one of them. Activate stops it and
// disables it if it was enabled, then starts the engine. The release has
// TakeoverWindow to pass verification or be committed; if it fails to start
// or verify, or the window runs out, the Agent restores last-known-good and
// starts the service again, enabling it if it was. So does a rollback, also
// one that comes after verification: only the commit makes a take-over
// final. The pending take-over is kept in the state directory, so an Agent
// restart in between still finishes it.
//
// From verification on, the service can't start for as long as Catboat may
// listen on one of the ports it held, see keptstopped.go.

// TakeoverWindow is how long a release that took over a service has to pass
// verification.
var TakeoverWindow = 60 * time.Second

// TakeoverResult is how a take-over went, for the audit log. One that
// succeeded is followed by a second result if a rollback undoes it before
// the commit.
type TakeoverResult struct {
	Unit     string
	Revision uint64
	Ports    []string // "<address>:<port>/<proto>" the service held
	// Succeeded: the release passed verification, or was committed without
	// one, and the service stays stopped; KeptStopped says that it can't
	// start either while Catboat listens on Ports. Otherwise the service
	// runs again and Reason says why: engine_start_failed,
	// verification_failed, rolled_back or not_verified_in_time.
	Succeeded   bool
	KeptStopped bool
	Reason      string
	// Error is set when the service could not be started again.
	Error string
}

type takeover struct {
	Unit       string    `json:"unit"`
	Revision   uint64    `json:"revision"`
	Ports      []string  `json:"ports,omitempty"`
	WasEnabled bool      `json:"was_enabled"`
	Deadline   time.Time `json:"deadline"`
	// Verified: the release passed verification, so the deadline is met
	// and only a rollback gives the ports back.
	Verified bool `json:"verified,omitempty"`
}

func (d *Driver) takeoverFile() string { return filepath.Join(d.StateDir, "takeover.json") }

// systemctl runs systemctl and returns its trimmed output; tests replace it.
var systemctl = func(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// portHolders finds who holds a port; tests replace it.
var portHolders = portowner.Table{}.Holders

func (d *Driver) pendingTakeover() (*takeover, bool) {
	var t takeover
	if err := state.ReadJSON(d.takeoverFile(), &t); err != nil {
		return nil, false
	}
	return &t, true
}

// beginTakeover stops rel's unit and disables it if it was enabled, and
// records the pending take-over. On error nothing has changed.
func (d *Driver) beginTakeover(ctx context.Context, rel *Release, ports []string) error {
	d.toMu.Lock()
	defer d.toMu.Unlock()
	unit := rel.TakeOverUnit
	enabled, _ := systemctl(ctx, "is-enabled", unit)
	t := takeover{Unit: unit, Revision: rel.Revision, Ports: ports, WasEnabled: enabled == "enabled",
		Deadline: time.Now().Add(TakeoverWindow)}
	// Recorded first: should the Agent stop in between, the service comes
	// back.
	if err := state.WriteJSON(d.takeoverFile(), t, 0o600); err != nil {
		return err
	}
	if out, err := systemctl(ctx, "stop", unit); err != nil {
		os.Remove(d.takeoverFile())
		return &StepError{Code: "takeover_failed", Detail: fmt.Sprintf("systemctl stop %s: %v %s", unit, err, out)}
	}
	if t.WasEnabled {
		if out, err := systemctl(ctx, "disable", unit); err != nil {
			systemctl(ctx, "start", unit)
			os.Remove(d.takeoverFile())
			return &StepError{Code: "takeover_failed", Detail: fmt.Sprintf("systemctl disable %s: %v %s", unit, err, out)}
		}
	}
	d.Log.Info("stopped a service to take over its ports", "unit", unit, "revision", rel.Revision, "ports", ports, "was_enabled", t.WasEnabled)
	d.armTakeover(t)
	return nil
}

// armTakeover reverts t once its deadline passes. The caller holds toMu.
func (d *Driver) armTakeover(t takeover) {
	if d.toTimer != nil {
		d.toTimer.Stop()
	}
	d.toTimer = time.AfterFunc(time.Until(t.Deadline), func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		d.revertTakeover(ctx, t.Revision, "not_verified_in_time", true)
	})
}

// verifiedTakeover notes that the release of a pending take-over passed
// verification: the window no longer matters.
func (d *Driver) verifiedTakeover(rev uint64) {
	d.toMu.Lock()
	defer d.toMu.Unlock()
	t, ok := d.pendingTakeover()
	if !ok || t.Revision != rev || t.Verified {
		return
	}
	d.disarmTakeover()
	t.Verified = true
	if err := state.WriteJSON(d.takeoverFile(), t, 0o600); err != nil {
		d.Log.Warn("could not save a verified take-over", "unit", t.Unit, "err", err)
	}
	d.tookOver(t)
}

// tookOver keeps the service of t from starting and tells OnTakeover that
// the take-over succeeded. The caller holds toMu.
func (d *Driver) tookOver(t *takeover) {
	d.Log.Info("took over a service", "unit", t.Unit, "revision", t.Revision)
	kept := d.keepStopped(t.Unit, t.Ports)
	d.takeoverDone(TakeoverResult{Unit: t.Unit, Revision: t.Revision, Ports: t.Ports, Succeeded: true, KeptStopped: kept})
}

// settleTakeover makes the pending take-over of rev final: the release was
// committed. One of an earlier release that passed verification is final
// too, as rev took over from it.
func (d *Driver) settleTakeover(rev uint64) {
	d.toMu.Lock()
	defer d.toMu.Unlock()
	t, ok := d.pendingTakeover()
	if !ok || t.Revision != rev && !(t.Verified && t.Revision < rev) {
		return
	}
	d.disarmTakeover()
	os.Remove(d.takeoverFile())
	if !t.Verified {
		d.tookOver(t)
	}
}

// disarmTakeover stops the window's timer. The caller holds toMu.
func (d *Driver) disarmTakeover() {
	if d.toTimer != nil {
		d.toTimer.Stop()
		d.toTimer = nil
	}
}

// revertTakeover gives the ports back to the service of a pending take-over
// of rev: last-known-good comes back unless restore is false (it already
// did), then the service starts again. It says whether a take-over was
// pending.
func (d *Driver) revertTakeover(ctx context.Context, rev uint64, reason string, restore bool) (bool, error) {
	d.toMu.Lock()
	defer d.toMu.Unlock()
	t, ok := d.pendingTakeover()
	if !ok || t.Revision != rev {
		return false, nil
	}
	d.disarmTakeover()
	var errs []error
	if restore {
		if err := d.restoreLKG(ctx); err != nil {
			errs = append(errs, fmt.Errorf("restore last-known-good: %w", err))
		}
	}
	if err := d.letGo(t.Unit); err != nil {
		errs = append(errs, fmt.Errorf("let %s start again: %w", t.Unit, err))
	}
	if t.WasEnabled {
		if out, err := systemctl(ctx, "enable", t.Unit); err != nil {
			errs = append(errs, fmt.Errorf("systemctl enable %s: %v %s", t.Unit, err, out))
		}
	}
	if out, err := systemctl(ctx, "start", t.Unit); err != nil {
		errs = append(errs, fmt.Errorf("systemctl start %s: %v %s", t.Unit, err, out))
	}
	os.Remove(d.takeoverFile())
	err := errors.Join(errs...)
	res := TakeoverResult{Unit: t.Unit, Revision: rev, Ports: t.Ports, Reason: reason}
	if err != nil {
		res.Error = err.Error()
		d.Log.Error("could not give the ports back to the service a release took over", "unit", t.Unit, "reason", reason, "err", err)
	} else {
		d.Log.Warn("gave the ports back to the service a release took over", "unit", t.Unit, "revision", rev, "reason", reason)
	}
	d.takeoverDone(res)
	return true, err
}

func (d *Driver) takeoverDone(r TakeoverResult) {
	if d.OnTakeover != nil {
		d.OnTakeover(r)
	}
}

// VerifyDone notes that rev passed verification for its pending take-over,
// if any, and reverts the take-over when verification failed: then the error
// says the Agent restored last-known-good and started the service again.
func (d *Driver) VerifyDone(ctx context.Context, rev uint64, verr error) error {
	if verr == nil {
		d.verifiedTakeover(rev)
		return nil
	}
	pending, err := d.revertTakeover(ctx, rev, "verification_failed", true)
	if !pending {
		return verr
	}
	se := &StepError{Code: "internal", Detail: verr.Error()}
	errors.As(verr, &se)
	out := &StepError{Code: se.Code, Detail: se.Detail, RolledBack: err == nil}
	if err != nil {
		out.Detail += "; giving the ports back to the service failed: " + err.Error()
	} else {
		out.Detail += "; last-known-good restored and the service it took over started again"
	}
	return out
}

// resumeTakeover finishes a take-over an earlier Agent process left
// pending: it reverts one whose window has run out, else waits for the
// rest of it. A verified one waits for its commit or a rollback.
func (d *Driver) resumeTakeover(ctx context.Context) {
	d.toMu.Lock()
	t, ok := d.pendingTakeover()
	ok = ok && !t.Verified
	if ok && time.Now().Before(t.Deadline) {
		d.armTakeover(*t)
	}
	d.toMu.Unlock()
	if ok && !time.Now().Before(t.Deadline) {
		rel, _, _ := d.Running()
		restore := rel == nil || rel.Revision == t.Revision
		d.revertTakeover(ctx, t.Revision, "not_verified_in_time", restore)
	}
}

// takeoverPorts checks the unit a release may take over against the ports
// that are busy: it must be a system service that holds at least one of
// them. It returns the ports it holds.
func takeoverPorts(unit string, busy []listenAddr) ([]string, error) {
	if !portowner.ValidUnit(unit) {
		return nil, &StepError{Code: "takeover_mismatch", Detail: fmt.Sprintf("%q is not a service the Agent may take over", unit)}
	}
	var held []string
	for _, a := range busy {
		for _, o := range a.holders {
			if o.Unit == unit {
				held = append(held, a.String())
				break
			}
		}
	}
	if len(held) == 0 {
		return nil, &StepError{Code: "takeover_mismatch", Detail: unit + " holds none of the ports this release listens on"}
	}
	return held, nil
}

// ProbePort says whether the engine could listen on address:port over
// proto ("tcp" or "udp"; an empty address is every address): free when it
// can be bound now, or engine when the running engine holds it. Otherwise
// holders are the other processes holding it, when /proc tells.
func (d *Driver) ProbePort(proto, address string, port int) (free, engine bool, holders []portowner.Owner) {
	cfg, err := json.Marshal(map[string]any{"inbounds": []map[string]any{{"type": "direct", "network": proto,
		"listen": address, "listen_port": port}}})
	if err != nil {
		return false, false, nil
	}
	busy := d.busyPorts(cfg)
	if len(busy) == 0 {
		d.mu.Lock()
		running := d.running != nil
		d.mu.Unlock()
		if running {
			if b, err := os.ReadFile(filepath.Join(d.currentLink(), "config.json")); err == nil {
				for _, a := range configAddrs(b) {
					if a.Proto == proto && portOf(a.Addr) == strconv.Itoa(port) {
						return true, true, nil
					}
				}
			}
		}
		return true, false, nil
	}
	return false, false, busy[0].holders
}
