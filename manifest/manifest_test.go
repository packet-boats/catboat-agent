// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package manifest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
)

var raw = []byte(`{"schema":1,"engine":"chantey","issued_at":"2026-10-22T00:00:00Z","releases":[{"version":"1.14.4-chantey.1",
"artifacts":[{"os":"linux","arch":"amd64","name":"chantey-1.14.4-chantey.1-linux-amd64.tar.gz","sha256":"e2bd","binary_path":"chantey-1.14.4-chantey.1-linux-amd64/chantey"}]}]}`)

func TestVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	sig := Sign(raw, priv)

	m, err := Verify(raw, sig, []ed25519.PublicKey{other, pub})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Find("chantey", "1.14.4-chantey.1", "linux", "amd64"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Find("chantey", "1.14.4-chantey.2", "linux", "amd64"); !errors.Is(err, ErrVersionNotFound) {
		t.Fatalf("unknown version: %v", err)
	}
	if _, err := m.Find("chantey", "1.14.4-chantey.1", "linux", "arm64"); !errors.Is(err, ErrPlatform) {
		t.Fatalf("unknown platform: %v", err)
	}

	tampered := bytes.Replace(raw, []byte(`"e2bd"`), []byte(`"0000"`), 1)
	if _, err := Verify(tampered, sig, []ed25519.PublicKey{pub}); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered manifest: %v", err)
	}
	if _, err := Verify(raw, sig, []ed25519.PublicKey{other}); !errors.Is(err, ErrSignature) {
		t.Fatalf("untrusted key: %v", err)
	}
	if _, err := Verify(raw, sig, nil); !errors.Is(err, ErrNoTrustedKeys) {
		t.Fatalf("no keys: %v", err)
	}
	extra := bytes.Replace(raw, []byte(`"schema":1,`), []byte(`"schema":1,"mirror":"x",`), 1)
	if _, err := Verify(extra, Sign(extra, priv), []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestParsePublicKeys(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	s := base64.StdEncoding.EncodeToString(pub)
	keys, err := ParsePublicKeys(" " + s + ", ," + s)
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys %d err %v", len(keys), err)
	}
	if _, err := ParsePublicKeys("bm90IGEga2V5"); err == nil {
		t.Fatal("short key accepted")
	}
	if keys, err := ParsePublicKeys(""); err != nil || len(keys) != 0 {
		t.Fatal("empty list")
	}
}
