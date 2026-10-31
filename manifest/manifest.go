// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package manifest defines the signed release manifest.
// Each Catboat release ships one manifest that pins the SHA-256 of every
// official engine binary it supports, and one for the Agent's own releases.
// The Agent installs nothing that a manifest does not list.
//
// A manifest's age is never checked, so an older manifest stays valid: the
// previous engine and an older control plane keep working. A build that must
// not be installed again, for example one with a security flaw, is listed in
// a later manifest's revoked list instead. Whoever installs or hands out a
// build (the Agent for the engine, the control plane when it picks a version
// or serves the Agent) remembers every revocation it has seen, from any
// manifest, and refuses those builds whichever manifest lists them. There is
// no override: a fix for a bad fix is a new build.
package manifest

import (
	"cmp"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// SchemaVersion is the only manifest schema this package reads.
const SchemaVersion = 1

type Manifest struct {
	Schema   int       `json:"schema"`
	Engine   string    `json:"engine"`    // "chantey", or "catboat-agent" for the Agent itself
	IssuedAt time.Time `json:"issued_at"` // informational; never compared
	Releases []Release `json:"releases"`
	// Revoked lists builds that must not be installed again, of any
	// component, not only this manifest's.
	Revoked []Revocation `json:"revoked,omitempty"`
}

type Release struct {
	Version   string     `json:"version"`
	Artifacts []Artifact `json:"artifacts"`
	// Source is the release's complete source archive, for a component
	// whose license asks for it to come with the binaries.
	Source *Source `json:"source,omitempty"`
}

// Source names a release's source archive.
type Source struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"` // hex
	URL    string `json:"url,omitempty"`
}

// Revocation names a build that is never installed again: a component's
// version and the SHA-256 of its release archives, one for each platform.
// A build matches when its component is the same and either its version or
// its archive's SHA-256 is listed.
type Revocation struct {
	Component string   `json:"component"` // "chantey", "catboat-agent", ...
	Version   string   `json:"version"`
	SHA256    []string `json:"sha256"` // hex, of the release archives
	Reason    string   `json:"reason,omitempty"`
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
	if err := m.checkRevoked(); err != nil {
		return nil, err
	}
	return &m, nil
}

// checkRevoked refuses a revoked list that names no build, and a manifest
// that revokes a build it also offers: it was released by mistake.
func (m *Manifest) checkRevoked() error {
	for _, r := range m.Revoked {
		if r.Component == "" || r.Version == "" || len(r.SHA256) == 0 {
			return fmt.Errorf("revoked build %s %s: component, version and sha256 are required", r.Component, r.Version)
		}
		for _, h := range r.SHA256 {
			if b, err := hex.DecodeString(h); err != nil || len(b) != 32 {
				return fmt.Errorf("revoked build %s %s: %q is not a SHA-256", r.Component, r.Version, h)
			}
		}
	}
	for _, rel := range m.Releases {
		for _, a := range rel.Artifacts {
			if r, ok := IsRevoked(m.Revoked, m.Engine, rel.Version, a.SHA256); ok {
				return fmt.Errorf("manifest offers %s %s, which it revokes", r.Component, rel.Version)
			}
		}
	}
	return nil
}

// IsRevoked returns the revocation that names a build, if one does: the
// same component, and the same version or one of its archives' SHA-256.
// An empty sha256 matches by version only.
func IsRevoked(revoked []Revocation, component, version, sha256 string) (Revocation, bool) {
	for _, r := range revoked {
		if r.Component != component {
			continue
		}
		if r.Version == version {
			return r, true
		}
		if sha256 != "" && slices.ContainsFunc(r.SHA256, func(h string) bool { return strings.EqualFold(h, sha256) }) {
			return r, true
		}
	}
	return Revocation{}, false
}

// MergeRevoked returns the builds that either list revokes, one entry for
// each component and version with the SHA-256 of both, in a stable order. A
// remembered list grows this way and never shrinks.
func MergeRevoked(a, b []Revocation) []Revocation {
	var out []Revocation
	for _, r := range slices.Concat(a, b) {
		i := slices.IndexFunc(out, func(o Revocation) bool { return o.Component == r.Component && o.Version == r.Version })
		if i < 0 {
			r.SHA256 = slices.Clone(r.SHA256)
			out = append(out, r)
			i = len(out) - 1
		} else {
			out[i].SHA256 = append(out[i].SHA256, r.SHA256...)
			if out[i].Reason == "" {
				out[i].Reason = r.Reason
			}
		}
		for j, h := range out[i].SHA256 {
			out[i].SHA256[j] = strings.ToLower(h)
		}
		slices.Sort(out[i].SHA256)
		out[i].SHA256 = slices.Compact(out[i].SHA256)
	}
	slices.SortFunc(out, func(x, y Revocation) int {
		return cmp.Or(strings.Compare(x.Component, y.Component), strings.Compare(x.Version, y.Version))
	})
	return out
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
