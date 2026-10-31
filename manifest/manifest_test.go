// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package manifest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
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

func TestRevoked(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := []ed25519.PublicKey{pub}
	h1 := "e2bd000000000000000000000000000000000000000000000000000000000001"
	h2 := "E2BD000000000000000000000000000000000000000000000000000000000002"
	withRevoked := func(list string) []byte {
		return bytes.Replace(raw, []byte(`"releases":`), []byte(`"revoked":`+list+`,"releases":`), 1)
	}

	// A later manifest revokes an earlier build, here 1.14.4-chantey.0.
	ok := withRevoked(`[{"component":"chantey","version":"1.14.4-chantey.0","sha256":["` + h1 + `","` + h2 + `"],"reason":"security fix"}]`)
	m, err := Verify(ok, Sign(ok, priv), keys)
	if err != nil {
		t.Fatal(err)
	}
	if r, hit := IsRevoked(m.Revoked, "chantey", "1.14.4-chantey.0", ""); !hit || r.Reason != "security fix" {
		t.Fatalf("by version: %v %v", r, hit)
	}
	if _, hit := IsRevoked(m.Revoked, "chantey", "1.14.4-chantey.7", strings.ToUpper(h1)); !hit {
		t.Fatal("the same archive under another version is the same build")
	}
	if _, hit := IsRevoked(m.Revoked, "catboat-agent", "1.14.4-chantey.0", h1); hit {
		t.Fatal("another component's build matched")
	}
	if _, hit := IsRevoked(m.Revoked, "chantey", "1.14.4-chantey.1", ""); hit {
		t.Fatal("an unrevoked version matched")
	}

	for name, list := range map[string]string{
		"no sha256":  `[{"component":"chantey","version":"1.14.4-chantey.0","sha256":[]}]`,
		"bad sha256": `[{"component":"chantey","version":"1.14.4-chantey.0","sha256":["e2bd"]}]`,
		"no version": `[{"component":"chantey","sha256":["` + h1 + `"]}]`,
		// The manifest offers 1.14.4-chantey.1 and must not revoke it.
		"offers what it revokes": `[{"component":"chantey","version":"1.14.4-chantey.1","sha256":["` + h1 + `"]}]`,
	} {
		bad := withRevoked(list)
		if _, err := Verify(bad, Sign(bad, priv), keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Nor revoke the archive it offers, under another version.
	bad := bytes.Replace(withRevoked(`[{"component":"chantey","version":"1.14.4-chantey.0","sha256":["`+h1+`"]}]`),
		[]byte(`"sha256":"e2bd"`), []byte(`"sha256":"`+h1+`"`), 1)
	if _, err := Verify(bad, Sign(bad, priv), keys); err == nil || !strings.Contains(err.Error(), "which it revokes") {
		t.Errorf("offers its archive: %v", err)
	}
}

func TestMergeRevoked(t *testing.T) {
	a := []Revocation{{Component: "chantey", Version: "1.14.4-chantey.2", SHA256: []string{"BB"}, Reason: "first"}}
	b := []Revocation{
		{Component: "chantey", Version: "1.14.4-chantey.2", SHA256: []string{"aa", "bb"}, Reason: "second"},
		{Component: "catboat-agent", Version: "1.0.0-alpha.1", SHA256: []string{"cc"}},
	}
	got := MergeRevoked(a, b)
	if len(got) != 2 || got[0].Component != "catboat-agent" || got[1].Reason != "first" ||
		strings.Join(got[1].SHA256, ",") != "aa,bb" {
		t.Fatalf("merged: %+v", got)
	}
	if a[0].SHA256[0] != "BB" {
		t.Fatal("MergeRevoked changed its input")
	}
	if len(MergeRevoked(nil, nil)) != 0 {
		t.Fatal("empty lists")
	}
}

func TestSource(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	src := bytes.Replace(raw, []byte(`"version":"1.14.4-chantey.1",`),
		[]byte(`"version":"1.14.4-chantey.1","source":{"name":"chantey-1.14.4-chantey.1-src.tar.gz","sha256":"fd9b"},`), 1)
	m, err := Verify(src, Sign(src, priv), []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	if s := m.Releases[0].Source; s == nil || s.Name != "chantey-1.14.4-chantey.1-src.tar.gz" {
		t.Fatalf("source: %+v", s)
	}
}
