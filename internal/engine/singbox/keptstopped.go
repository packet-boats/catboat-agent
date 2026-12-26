// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/packet-boats/catboat-agent/internal/state"
)

// Stopping and disabling a service that was taken over does not keep it
// stopped: the job that renews the old server's certificate may restart it
// by name. It would then try again and again to get its ports back, and win
// them the next time the engine restarts. So while Catboat may listen on one
// of those ports, a drop-in makes systemd refuse to start the service.
//
// "systemctl mask" can't do that for a unit file in /etc/systemd/system,
// where many install scripts put theirs. The drop-in is in /run, so it takes
// no part in the server's own configuration and the Agent, to which /etc is
// read-only, can write it. A reboot drops it and Resume puts it back. It is
// gone for good once neither the running release nor last-known-good listens
// on the ports, or when the Host leaves Catboat or the Agent is uninstalled.

// KeptStoppedDropIn is the name of the drop-in, in <unit>.d.
const KeptStoppedDropIn = "90-catboat-kept-stopped.conf"

// runtimeUnits is systemd's directory for unit files until the next boot;
// tests replace it.
var runtimeUnits = "/run/systemd/system"

type keptUnit struct {
	Unit  string   `json:"unit"`
	Ports []string `json:"ports"` // "<address>:<port>/<proto>"
}

func (d *Driver) keptFile() string { return filepath.Join(d.StateDir, "kept-stopped.json") }

func keptDropIn(unit string) string {
	return filepath.Join(runtimeUnits, unit+".d", KeptStoppedDropIn)
}

// writeKeptDropIn keeps unit from starting while the drop-in is there:
// removing the file is enough to start it again.
func writeKeptDropIn(unit string) error {
	p := keptDropIn(unit)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(`# Written by catboat-agent. Catboat took over the ports of this service, so it
# must not start: it would take them back when Catboat's engine restarts.
# The Agent removes this file once Catboat no longer listens on them. To
# start the service before that, stop Catboat's listeners or give the service
# other ports, then delete this file.
[Unit]
AssertPathExists=!`+p+"\n"), 0o644)
}

// removeKeptDropIn removes unit's drop-in, and its directory if that leaves
// it empty.
func removeKeptDropIn(unit string) error {
	p := keptDropIn(unit)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	os.Remove(filepath.Dir(p))
	return nil
}

func (d *Driver) keptUnits() []keptUnit {
	var kept []keptUnit
	if err := state.ReadJSON(d.keptFile(), &kept); err != nil && !errors.Is(err, os.ErrNotExist) {
		d.logger().Warn("could not read which services are kept stopped", "err", err)
	}
	return kept
}

func (d *Driver) saveKeptUnits(kept []keptUnit) error {
	if len(kept) == 0 {
		if err := os.Remove(d.keptFile()); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return state.WriteJSON(d.keptFile(), kept, 0o600)
}

func reloadUnits() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return systemctl(ctx, "daemon-reload")
}

// keepStopped keeps a service that was taken over from starting. It says
// whether that worked; the take-over stands either way.
func (d *Driver) keepStopped(unit string, ports []string) bool {
	d.keptMu.Lock()
	defer d.keptMu.Unlock()
	kept := slices.DeleteFunc(d.keptUnits(), func(k keptUnit) bool { return k.Unit == unit })
	err := d.saveKeptUnits(append(kept, keptUnit{Unit: unit, Ports: ports}))
	if err == nil {
		err = writeKeptDropIn(unit)
	}
	if err == nil {
		_, err = reloadUnits()
	}
	if err != nil {
		d.logger().Warn("could not keep the service a release took over from starting; make sure nothing on this server starts it", "unit", unit, "err", err)
	}
	return err == nil
}

// letGo lets a service start again that keepStopped kept from it.
func (d *Driver) letGo(unit string) error {
	d.keptMu.Lock()
	defer d.keptMu.Unlock()
	kept := d.keptUnits()
	i := slices.IndexFunc(kept, func(k keptUnit) bool { return k.Unit == unit })
	if i < 0 {
		return nil
	}
	if err := removeKeptDropIn(unit); err != nil {
		return err
	}
	if out, err := reloadUnits(); err != nil {
		d.logger().Warn("systemctl daemon-reload failed", "err", err, "output", out)
	}
	return d.saveKeptUnits(slices.Delete(kept, i, i+1))
}

// LetServicesGo lets every service start again that was taken over: the Host
// leaves Catboat.
func (d *Driver) LetServicesGo() {
	d.keptMu.Lock()
	units := d.keptUnits()
	d.keptMu.Unlock()
	for _, k := range units {
		if err := d.letGo(k.Unit); err != nil {
			d.logger().Error("could not let a service start again that Catboat had taken over; delete the file by hand", "unit", k.Unit, "file", keptDropIn(k.Unit), "err", err)
		}
	}
}

// syncKeptStopped lets go of the services whose ports neither the running
// release nor last-known-good listens on, and keeps the others from
// starting, also after a reboot. A service whose drop-in is gone but that is
// enabled or runs is the operator's again.
func (d *Driver) syncKeptStopped(ctx context.Context) {
	d.keptMu.Lock()
	defer d.keptMu.Unlock()
	kept := d.keptUnits()
	if len(kept) == 0 {
		return
	}
	listens := map[string]bool{}
	for _, link := range []string{d.currentLink(), d.lkgLink()} {
		b, err := os.ReadFile(filepath.Join(link, "config.json"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			d.logger().Warn("could not tell which ports Catboat listens on; the services it keeps stopped stay so", "err", err)
			return
		}
		for _, a := range configAddrs(b) {
			listens[portOf(a.Addr)+"/"+a.Proto] = true
		}
	}
	var stay []keptUnit
	changed := false
	for _, k := range kept {
		_, statErr := os.Stat(keptDropIn(k.Unit))
		missing := errors.Is(statErr, os.ErrNotExist)
		switch {
		case !slices.ContainsFunc(k.Ports, func(p string) bool { return listens[p[strings.LastIndex(p, ":")+1:]] }):
			if err := removeKeptDropIn(k.Unit); err != nil {
				d.logger().Error("could not let a service start again that Catboat had taken over; delete the file by hand", "unit", k.Unit, "file", keptDropIn(k.Unit), "err", err)
				stay = append(stay, k)
				continue
			}
			changed = changed || !missing
			d.logger().Info("Catboat no longer listens on the ports of a service it took over; the service can start again", "unit", k.Unit, "ports", k.Ports)
		case missing && unitInUse(ctx, k.Unit):
			d.logger().Info("a service Catboat had taken over is in use again; no longer keeping it stopped", "unit", k.Unit)
		case missing:
			if err := writeKeptDropIn(k.Unit); err != nil {
				d.logger().Warn("could not keep a service Catboat took over from starting", "unit", k.Unit, "err", err)
			}
			changed = true
			stay = append(stay, k)
		default:
			stay = append(stay, k)
		}
	}
	if err := d.saveKeptUnits(stay); err != nil {
		d.logger().Warn("could not save which services are kept stopped", "err", err)
	}
	if changed {
		if out, err := reloadUnits(); err != nil {
			d.logger().Warn("systemctl daemon-reload failed", "err", err, "output", out)
		}
	}
}

// unitInUse says whether the operator turned a service on again.
func unitInUse(ctx context.Context, unit string) bool {
	enabled, _ := systemctl(ctx, "is-enabled", unit)
	active, _ := systemctl(ctx, "is-active", unit)
	return enabled == "enabled" || active == "active"
}
