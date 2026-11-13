// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/packet-boats/catboat-agent/internal/state"
	"github.com/packet-boats/catboat-agent/manifest"
)

// EngineName is the engine identifier used in manifests and the protocol.
const EngineName = "chantey"

// binaryName is the engine binary's file name in its install directory.
const binaryName = "chantey"

// BinaryName is the engine's file name in its version directory.
const BinaryName = binaryName

// InstallError carries a stable code for the control plane.
type InstallError struct {
	Code   string
	Detail string
}

func (e *InstallError) Error() string { return e.Code + ": " + e.Detail }

// Fetcher streams an artifact named in the manifest from the control plane.
type Fetcher func(ctx context.Context, name, sha256hex string, w io.Writer) error

// Install verifies the signed manifest, fetches the archive for this platform,
// checks its SHA-256 and installs the binary. It returns the binary's SHA-256.
// The builds the manifest revokes are remembered first, and a revoked build
// is refused whichever manifest offers it, even when it is already on disk.
// An engine that is already running is not touched.
func (d *Driver) Install(ctx context.Context, version string, raw, sig []byte, trusted []ed25519.PublicKey, fetch Fetcher) (string, error) {
	m, err := manifest.Verify(raw, sig, trusted)
	if err != nil {
		code := "manifest_invalid"
		switch {
		case errors.Is(err, manifest.ErrNoTrustedKeys):
			code = "no_trusted_manifest_keys"
		case errors.Is(err, manifest.ErrSignature):
			code = "manifest_signature_invalid"
		}
		return "", &InstallError{code, err.Error()}
	}
	revoked, err := state.RememberRevoked(d.StateDir, m.Revoked)
	if err != nil {
		return "", &InstallError{"revoked_list_unwritable", err.Error()}
	}
	art, err := m.Find(EngineName, version, runtime.GOOS, runtime.GOARCH)
	if r, ok := manifest.IsRevoked(revoked, EngineName, version, art.SHA256); ok {
		detail := fmt.Sprintf("%s %s", EngineName, version)
		if r.Reason != "" {
			detail += ": " + r.Reason
		}
		return "", &InstallError{"build_revoked", detail}
	}
	if err != nil {
		code := "version_not_in_manifest"
		if errors.Is(err, manifest.ErrPlatform) {
			code = "platform_not_in_manifest"
		}
		return "", &InstallError{code, fmt.Sprintf("%s %s %s/%s", EngineName, version, runtime.GOOS, runtime.GOARCH)}
	}

	if sum, ok := d.installedSum(version); ok {
		return sum, nil
	}

	dir := d.engineDir(version)
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".install-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)

	archive := filepath.Join(tmp, "archive")
	f, err := os.Create(archive)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	err = fetch(ctx, art.Name, art.SHA256, io.MultiWriter(f, h))
	f.Close()
	if err != nil {
		return "", &InstallError{"artifact_fetch_failed", err.Error()}
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, art.SHA256) {
		return "", &InstallError{"sha256_mismatch", fmt.Sprintf("%s: got %s, manifest pins %s", art.Name, got, art.SHA256)}
	}

	bin := filepath.Join(tmp, binaryName)
	if err := extract(archive, art.BinaryPath, bin); err != nil {
		return "", &InstallError{"artifact_unpack_failed", err.Error()}
	}
	out, err := exec.CommandContext(ctx, bin, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), version) {
		return "", &InstallError{"engine_version_mismatch", strings.TrimSpace(string(out))}
	}
	binSum, err := fileSHA256(bin)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(tmp, "binary.sha256"), []byte(binSum), 0o644); err != nil {
		return "", err
	}
	os.Remove(archive)
	if err := os.Rename(tmp, dir); err != nil {
		return "", err
	}
	return binSum, nil
}

func (d *Driver) engineDir(version string) string {
	return filepath.Join(d.StateDir, "engines", EngineName, version)
}

func (d *Driver) binary(version string) string {
	return filepath.Join(d.engineDir(version), binaryName)
}

// installedSum returns the recorded binary SHA-256 if this version is installed
// and the binary on disk still matches it.
func (d *Driver) installedSum(version string) (string, bool) {
	want, err := os.ReadFile(filepath.Join(d.engineDir(version), "binary.sha256"))
	if err != nil {
		return "", false
	}
	got, err := fileSHA256(d.binary(version))
	if err != nil || got != strings.TrimSpace(string(want)) {
		return "", false
	}
	return got, true
}

func extract(archive, member, dst string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("%s not found in archive", member)
		}
		if err != nil {
			return err
		}
		if filepath.Clean(hdr.Name) != filepath.Clean(member) || hdr.Typeflag != tar.TypeReg {
			continue
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, io.LimitReader(tr, 512<<20)); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	}
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
