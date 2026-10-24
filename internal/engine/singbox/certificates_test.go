// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const certID = "6f0c1a9e-3b2d-4c5e-8f70-112233445566"

func TestSelfSignedCertificate(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	c, err := d.SelfSignedCertificate(certID, "", []string{"www.example.com"}, false)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(c.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Errorf("default key is %T, want ECDSA", cert.PublicKey)
	}
	if c.SPKISHA256 != sha256.Sum256(cert.RawSubjectPublicKeyInfo) {
		t.Error("SPKISHA256 is not the digest of the certificate's public key")
	}
	if !slices.Equal(cert.DNSNames, []string{"www.example.com"}) || cert.IsCA {
		t.Errorf("names %v, CA %v", cert.DNSNames, cert.IsCA)
	}
	if left := time.Until(cert.NotAfter); left < SelfSignedLifetime-2*time.Hour {
		t.Errorf("valid for %v more", left)
	}

	// The engine serves it from these paths, relative to the state directory.
	dir := filepath.Join(d.StateDir, "certificates", certID)
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{
		filepath.Dir(dir): 0o710, dir: 0o710,
		filepath.Join(dir, "key.pem"): 0o640, filepath.Join(dir, "cert.pem"): 0o640,
	} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v, want mode %v", p, fi.Mode().Perm(), want)
		}
	}

	again, err := d.SelfSignedCertificate(certID, "", []string{"www.example.com"}, false)
	if err != nil || !slices.Equal(again.Certificate, c.Certificate) {
		t.Fatalf("asked again: %v; the certificate changed, which breaks the clients that pin it", err)
	}
	rotated, err := d.SelfSignedCertificate(certID, "", nil, true)
	if err != nil || rotated.SPKISHA256 == c.SPKISHA256 {
		t.Fatalf("rotate_key: %v; the key did not change", err)
	}
}

func TestSelfSignedCertificateKeyTypes(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	c, err := d.SelfSignedCertificate(certID, "rsa-2048", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if cert, _ := x509.ParseCertificate(c.Certificate); cert == nil || cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		t.Error("an RSA certificate without key encipherment")
	} else if _, ok := cert.PublicKey.(*rsa.PublicKey); !ok {
		t.Errorf("rsa-2048 key is %T", cert.PublicKey)
	}
	if _, err := d.SelfSignedCertificate("6f0c1a9e-3b2d-4c5e-8f70-112233445567", "ed448", nil, false); err == nil {
		t.Error("an unknown key type was accepted")
	}
}

func TestSelfSignedCertificateRefuses(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	for _, id := range []string{"", "../../etc", "6f0c1a9e-3b2d-4c5e-8f70-11223344556/", "6f0c1a9e_3b2d_4c5e_8f70_112233445566"} {
		if _, err := d.SelfSignedCertificate(id, "", nil, false); err == nil {
			t.Errorf("certificate ID %q was accepted", id)
		}
	}

	// A key that is not the certificate's is not served as if it were.
	if _, err := d.SelfSignedCertificate(certID, "", nil, false); err != nil {
		t.Fatal(err)
	}
	other := "6f0c1a9e-3b2d-4c5e-8f70-112233445567"
	if _, err := d.SelfSignedCertificate(other, "", nil, false); err != nil {
		t.Fatal(err)
	}
	key, _ := os.ReadFile(filepath.Join(d.StateDir, "certificates", other, "key.pem"))
	os.WriteFile(filepath.Join(d.StateDir, "certificates", certID, "key.pem"), key, 0o640)
	if _, err := d.SelfSignedCertificate(certID, "", nil, false); err == nil {
		t.Error("a certificate with another certificate's key was kept")
	}
}
