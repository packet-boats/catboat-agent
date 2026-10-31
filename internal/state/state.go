// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package state persists the Agent's enrollment and deployment state. Files
// are replaced atomically, so a crash leaves either the old or the new state.
package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/packet-boats/catboat-agent/manifest"
)

// Enrollment is written once by "catboat-agent enroll".
type Enrollment struct {
	Server     string `json:"server"`      // host:port of the control plane Agent listener
	ServerName string `json:"server_name"` // TLS name of the control plane
	AgentID    string `json:"agent_id"`
	HostID     string `json:"host_id"`
	TenantID   string `json:"tenant_id"`
	HostName   string `json:"-"` // from the enrollment response, for enroll to print; not kept
}

// Deployment tracks which revision runs and which one is last-known-good.
type Deployment struct {
	ActiveRevision uint64 `json:"active_revision"`
	LKGRevision    uint64 `json:"lkg_revision"`
	EngineVersion  string `json:"engine_version"`
	// Completed remembers the result of each (operation, phase) so that a
	// repeated command is answered without being run again.
	Completed map[string][]byte `json:"completed,omitempty"`
}

// Controller is what the Agent knows about the control plane's leadership.
type Controller struct {
	// Generation and Term are the highest pair seen on a ControllerEnvelope,
	// compared generation first.
	Generation uint64 `json:"generation"`
	Term       uint64 `json:"term"`
	// Endpoints are the control plane nodes to try, in order, from
	// ControlPlaneEndpoints; empty means the enrolled address only.
	Endpoints []string `json:"endpoints,omitempty"`
}

type Dir struct {
	Path string
	mu   sync.Mutex
}

func (d *Dir) LoadEnrollment() (*Enrollment, error) {
	var e Enrollment
	if err := readJSON(filepath.Join(d.Path, "enrollment.json"), &e); err != nil {
		return nil, err
	}
	return &e, nil
}

func (d *Dir) SaveEnrollment(e *Enrollment) error {
	return writeJSON(filepath.Join(d.Path, "enrollment.json"), e, 0o600)
}

func (d *Dir) LoadDeployment() (*Deployment, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var s Deployment
	err := readJSON(filepath.Join(d.Path, "deployment.json"), &s)
	if errors.Is(err, os.ErrNotExist) {
		return &Deployment{Completed: map[string][]byte{}}, nil
	}
	if s.Completed == nil {
		s.Completed = map[string][]byte{}
	}
	return &s, err
}

func (d *Dir) SaveDeployment(s *Deployment) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	// Keep the idempotency memory bounded.
	if len(s.Completed) > 256 {
		s.Completed = map[string][]byte{}
	}
	return writeJSON(filepath.Join(d.Path, "deployment.json"), s, 0o600)
}

func (d *Dir) LoadController() (*Controller, error) {
	var c Controller
	err := readJSON(filepath.Join(d.Path, "controller.json"), &c)
	if errors.Is(err, os.ErrNotExist) {
		return &Controller{}, nil
	}
	return &c, err
}

func (d *Dir) SaveController(c *Controller) error {
	return writeJSON(filepath.Join(d.Path, "controller.json"), c, 0o600)
}

// revokedMu serialises changes to revoked.json across every Dir and Driver
// that share a state directory.
var revokedMu sync.Mutex

// RememberRevoked adds the builds a verified manifest revokes to the ones
// this Host has seen before, in <dir>/revoked.json, and returns them all. The
// list only grows: a build stays refused after the manifest that named it is
// replaced, so an older manifest cannot bring it back.
func RememberRevoked(dir string, add []manifest.Revocation) ([]manifest.Revocation, error) {
	revokedMu.Lock()
	defer revokedMu.Unlock()
	p := filepath.Join(dir, "revoked.json")
	var known []manifest.Revocation
	if err := readJSON(p, &known); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	all := manifest.MergeRevoked(known, add)
	if len(add) == 0 {
		return all, nil
	}
	if err := writeJSON(p, all, 0o600); err != nil {
		return nil, err
	}
	return all, nil
}

func readJSON(p string, v any) error {
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// WriteJSON writes v to p atomically with the given mode.
func WriteJSON(p string, v any, mode os.FileMode) error { return writeJSON(p, v, mode) }

// ReadJSON reads p into v.
func ReadJSON(p string, v any) error { return readJSON(p, v) }

func writeJSON(p string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
