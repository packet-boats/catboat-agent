// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/packet-boats/catboat-agent/manifest"
)

// fakeEngine is a release archive whose binary is a script that prints the
// version, which is all Install runs.
func fakeEngine(t *testing.T, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	script := fmt.Sprintf("#!/bin/sh\necho 'chantey version %s'\n", version)
	dir := "chantey-" + version + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if err := tw.WriteHeader(&tar.Header{Name: dir + "/chantey", Mode: 0o755, Size: int64(len(script)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(script))
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

type fakeRelease struct {
	version string
	archive []byte
}

func (r fakeRelease) sum() string {
	h := sha256.Sum256(r.archive)
	return hex.EncodeToString(h[:])
}

func (r fakeRelease) name() string { return "chantey-" + r.version + ".tar.gz" }

// signed returns a manifest offering rels and revoking revoked, signed
// with key.
func signed(t *testing.T, key ed25519.PrivateKey, rels []fakeRelease, revoked []manifest.Revocation) ([]byte, []byte) {
	t.Helper()
	m := manifest.Manifest{Schema: manifest.SchemaVersion, Engine: EngineName, IssuedAt: time.Unix(0, 0).UTC(), Revoked: revoked}
	for _, r := range rels {
		m.Releases = append(m.Releases, manifest.Release{Version: r.version, Artifacts: []manifest.Artifact{{
			OS: runtime.GOOS, Arch: runtime.GOARCH, Name: r.name(), SHA256: r.sum(),
			BinaryPath: "chantey-" + r.version + "-" + runtime.GOOS + "-" + runtime.GOARCH + "/chantey",
		}}})
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw, manifest.Sign(raw, key)
}

func fetcher(rels ...fakeRelease) Fetcher {
	return func(_ context.Context, name, _ string, w io.Writer) error {
		for _, r := range rels {
			if r.name() == name {
				_, err := w.Write(r.archive)
				return err
			}
		}
		return errors.New("no such artifact")
	}
}

func installCode(err error) string {
	var ie *InstallError
	if errors.As(err, &ie) {
		return ie.Code
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func TestInstallRefusesRevokedBuilds(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("runs the fake engine as a shell script")
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	trusted := []ed25519.PublicKey{pub}
	v1 := fakeRelease{"1.14.4-chantey.1", fakeEngine(t, "1.14.4-chantey.1")}
	v2 := fakeRelease{"1.14.4-chantey.2", fakeEngine(t, "1.14.4-chantey.2")}
	fetch := fetcher(v1, v2)
	ctx := context.Background()
	dir := t.TempDir()
	d := &Driver{StateDir: dir}

	// The first release offers v1 and v2; v1 is installed.
	oldRaw, oldSig := signed(t, key, []fakeRelease{v1, v2}, nil)
	if _, err := d.Install(ctx, v1.version, oldRaw, oldSig, trusted, fetch); err != nil {
		t.Fatalf("install v1: %v", err)
	}
	if _, err := d.Install(ctx, v1.version, oldRaw, oldSig[1:], trusted, fetch); installCode(err) != "manifest_signature_invalid" {
		t.Fatalf("bad signature: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "revoked.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("revoked.json written without a revocation: %v", err)
	}

	// A later release revokes v1. A manifest can't offer what it revokes.
	rev := manifest.Revocation{Component: EngineName, Version: v1.version, SHA256: []string{v1.sum()}, Reason: "security fix"}
	badRaw, badSig := signed(t, key, []fakeRelease{v1, v2}, []manifest.Revocation{rev})
	if _, err := d.Install(ctx, v2.version, badRaw, badSig, trusted, fetch); installCode(err) != "manifest_invalid" {
		t.Fatalf("manifest offering a build it revokes: %v", err)
	}
	newRaw, newSig := signed(t, key, []fakeRelease{v2}, []manifest.Revocation{rev})
	if _, err := d.Install(ctx, v2.version, newRaw, newSig, trusted, fetch); err != nil {
		t.Fatalf("install v2: %v", err)
	}

	// The older manifest is still valid, but v1 is refused from it now,
	// although its binary is still on disk, and so is v2's.
	_, err := d.Install(ctx, v1.version, oldRaw, oldSig, trusted, fetch)
	if installCode(err) != "build_revoked" {
		t.Fatalf("v1 from the older manifest: %v", err)
	}
	if want := "chantey 1.14.4-chantey.1: security fix"; err.(*InstallError).Detail != want {
		t.Fatalf("detail %q, want %q", err.(*InstallError).Detail, want)
	}
	if _, err := d.Install(ctx, v2.version, oldRaw, oldSig, trusted, fetch); err != nil {
		t.Fatalf("v2 from the older manifest: %v", err)
	}

	// The same bytes under another version are the same build.
	alias := fakeRelease{"1.14.4-chantey.9", v1.archive}
	aliasRaw, aliasSig := signed(t, key, []fakeRelease{alias}, nil)
	if _, err := d.Install(ctx, alias.version, aliasRaw, aliasSig, trusted, fetcher(alias)); installCode(err) != "build_revoked" {
		t.Fatalf("revoked archive under another version: %v", err)
	}

	// The list survives a new Driver, as after an Agent restart, and is
	// what the Host has seen, not what the latest manifest says.
	d2 := &Driver{StateDir: dir}
	if _, err := d2.Install(ctx, v1.version, oldRaw, oldSig, trusted, fetch); installCode(err) != "build_revoked" {
		t.Fatalf("after a restart: %v", err)
	}
	var kept []manifest.Revocation
	b, _ := os.ReadFile(filepath.Join(dir, "revoked.json"))
	if err := json.Unmarshal(b, &kept); err != nil || len(kept) != 1 || kept[0].Version != v1.version {
		t.Fatalf("revoked.json: %s (%v)", b, err)
	}
}
