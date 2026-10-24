// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package manifest defines the signed release manifest.
// Each Catboat release ships one manifest that pins the SHA-256 of every
// official engine binary it supports, and one for the Agent's own releases.
// The Agent installs nothing that a manifest does not list.
package manifest

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SchemaVersion is the only manifest schema this package reads.
const SchemaVersion = 1

type Manifest struct {
	Schema   int       `json:"schema"`
	Engine   string    `json:"engine"` // "chantey", or "catboat-agent" for the Agent itself
	IssuedAt time.Time `json:"issued_at"`
	Releases []Release `json:"releases"`
}

type Release struct {
	Version   string     `json:"version"`
	Artifacts []Artifact `json:"artifacts"`
}

type Artifact struct {
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Name       string `json:"name"`        // file name of the official release archive
	SHA256     string `json:"sha256"`      // hex
	BinaryPath string `json:"binary_path"` // path of the engine binary inside the archive
	URL        string `json:"url,omitempty"`
}

var (
	ErrSignature       = errors.New("manifest signature is not valid for any trusted key")
	ErrNoTrustedKeys   = errors.New("no trusted manifest keys are built into this agent")
	ErrVersionNotFound = errors.New("engine version is not in the signed manifest")
	ErrPlatform        = errors.New("signed manifest has no artifact for this platform")
)

// Sign returns an Ed25519 signature over the exact manifest bytes.
func Sign(raw []byte, key ed25519.PrivateKey) []byte {
	return ed25519.Sign(key, raw)
}

// Verify checks the signature against each trusted key and parses the manifest.
func Verify(raw, sig []byte, trusted []ed25519.PublicKey) (*Manifest, error) {
	if len(trusted) == 0 {
		return nil, ErrNoTrustedKeys
	}
	ok := false
	for _, k := range trusted {
		if ed25519.Verify(k, raw, sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, ErrSignature
	}
	var m Manifest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if m.Schema != SchemaVersion {
		return nil, fmt.Errorf("unsupported manifest schema %d", m.Schema)
	}
	return &m, nil
}

// Find returns the artifact for an engine version and platform.
func (m *Manifest) Find(engine, version, goos, goarch string) (Artifact, error) {
	if m.Engine != engine {
		return Artifact{}, fmt.Errorf("manifest is for engine %q, not %q", m.Engine, engine)
	}
	for _, r := range m.Releases {
		if r.Version != version {
			continue
		}
		for _, a := range r.Artifacts {
			if a.OS == goos && a.Arch == goarch {
				return a, nil
			}
		}
		return Artifact{}, ErrPlatform
	}
	return Artifact{}, ErrVersionNotFound
}

// ParsePublicKeys reads a comma-separated list of base64 Ed25519 public keys.
func ParsePublicKeys(s string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(part)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid manifest public key %q", part)
		}
		keys = append(keys, ed25519.PublicKey(b))
	}
	return keys, nil
}
