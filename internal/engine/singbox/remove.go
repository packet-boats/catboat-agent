// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/packet-boats/catboat-agent/internal/clock"
)

// Certificates the Host no longer needs are removed when the control plane
// asks, naming the ones to keep. A certificate is kept anyway while a
// configuration the engine may run names its files: the running one,
// last-known-good, and any prepared after last-known-good, which a rollout
// may still activate. So is one made, kept or installed in the last
// pendingCertificateGrace that no committed configuration named yet: a
// rollout makes its entry's certificate before it prepares the
// configuration that names it, and another rollout's cleanup may come in
// between.

// pendingCertificateGrace is how long a certificate made, kept or
// installed is protected while no committed configuration names it.
const pendingCertificateGrace = 10 * time.Minute

// RemovedCertificate is a certificate RemoveCertificates deleted, or
// failed to.
type RemovedCertificate struct {
	ID       string
	Serial   string    // hex; empty for a key whose chain never came
	NotAfter time.Time // zero without a chain
	Err      error     // why it could not be removed
}

// touch marks a certificate as made, kept or installed now. certMu is held.
func (d *Driver) touch(id string) {
	if d.pending == nil {
		d.pending = map[string]time.Time{}
	}
	d.pending[strings.ToLower(id)] = clock.Now()
}

// RemoveCertificates deletes every certificate under the state directory
// that is neither in keep nor protected, and returns what it deleted. It
// only removes directories named by a certificate ID; anything else there,
// such as a symbolic link, is left alone and not followed. A failure on one
// certificate is in its Err and the others are still removed. If it cannot
// tell which certificates a configuration names, it removes nothing.
func (d *Driver) RemoveCertificates(keep []string) ([]RemovedCertificate, error) {
	d.certMu.Lock()
	defer d.certMu.Unlock()
	protect, err := d.certificatesInUse()
	if err != nil {
		return nil, err
	}
	for _, id := range keep {
		protect[strings.ToLower(id)] = true
	}
	now := clock.Now()
	for id, at := range d.pending {
		if now.Sub(at) < pendingCertificateGrace {
			protect[id] = true
		} else {
			delete(d.pending, id)
		}
	}

	root := filepath.Join(d.StateDir, "certificates")
	ents, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []RemovedCertificate
	for _, e := range ents {
		p := filepath.Join(root, e.Name())
		if !validID(e.Name()) {
			d.logger().Warn("not a certificate; left alone", "path", p)
			continue
		}
		fi, err := os.Lstat(p)
		if err != nil {
			out = append(out, RemovedCertificate{ID: e.Name(), Err: err})
			continue
		}
		if !fi.IsDir() {
			d.logger().Warn("not a certificate directory; left alone", "path", p, "type", fi.Mode().Type().String())
			continue
		}
		id := strings.ToLower(e.Name())
		if protect[id] {
			continue
		}
		rc := RemovedCertificate{ID: e.Name()}
		cp := filepath.Join(p, "cert.pem")
		if cfi, err := os.Lstat(cp); err == nil && cfi.Mode().IsRegular() {
			if b, err := os.ReadFile(cp); err == nil {
				if _, leaf, err := parseChain(b); err == nil {
					s := served(e.Name(), leaf)
					rc.Serial, rc.NotAfter = s.Serial, s.NotAfter
				}
			}
		}
		if err := os.RemoveAll(p); err != nil {
			rc.Err = err
		} else {
			delete(d.pending, id)
		}
		out = append(out, rc)
	}
	slices.SortFunc(out, func(a, b RemovedCertificate) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// certificatesInUse are the certificates that a configuration the engine
// may run names: the one "current" points to, last-known-good, and those
// prepared after last-known-good.
func (d *Driver) certificatesInUse() (map[string]bool, error) {
	ids := map[string]bool{}
	add := func(dir string) error {
		got, err := releaseCertificates(dir)
		if err != nil {
			return err
		}
		for id := range got {
			ids[id] = true
		}
		return nil
	}
	for _, link := range []string{d.currentLink(), d.lkgLink()} {
		target, err := os.Readlink(link)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := add(target); err != nil {
			return nil, err
		}
	}
	lkg := d.LKGRevision()
	ents, err := os.ReadDir(d.releasesDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range ents {
		if !e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		rev, err := strconv.ParseUint(strings.SplitN(e.Name(), "-", 2)[0], 10, 64)
		if err != nil || rev <= lkg {
			continue
		}
		if err := add(filepath.Join(d.releasesDir(), e.Name())); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// releaseCertificates are the certificates a release's configuration
// names.
func releaseCertificates(dir string) (map[string]bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, err
	}
	return configCertificates(b)
}

// configCertificates are the certificates whose files a configuration's
// inbounds name, by the paths certificates/<id>/cert.pem and key.pem
// relative to the state directory. IDs are lowercase.
func configCertificates(config []byte) (map[string]bool, error) {
	var c sbConfig
	if err := json.Unmarshal(config, &c); err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, in := range c.Inbounds {
		if in.TLS == nil {
			continue
		}
		for _, p := range []string{in.TLS.CertificatePath, in.TLS.KeyPath} {
			if id, ok := certificateOf(p); ok {
				ids[id] = true
			}
		}
	}
	return ids, nil
}

// certificateOf returns the certificate whose directory path is in, if
// any.
func certificateOf(path string) (string, bool) {
	rest, ok := strings.CutPrefix(filepath.ToSlash(filepath.Clean(path)), "certificates/")
	if !ok {
		return "", false
	}
	id, _, ok := strings.Cut(rest, "/")
	if !ok || !validID(id) {
		return "", false
	}
	return strings.ToLower(id), true
}
