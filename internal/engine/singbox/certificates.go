// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Certificates for the engine's TLS inbounds live under the state
// directory, the engine's working directory, at certificates/<id>/key.pem
// and cert.pem; engine configurations name them by these relative paths.
// Their private keys are made here and never leave the Host.

// SelfSignedLifetime is how long a self-signed certificate is valid for.
// Clients pin its key or the certificate itself and then do not check its
// validity, so it is never renewed: a new certificate would break the
// clients that pin the old one.
const SelfSignedLifetime = 10 * 365 * 24 * time.Hour

// CertificateKey describes a certificate's key and, for a self-signed one,
// the certificate.
type CertificateKey struct {
	SPKISHA256  [32]byte // SHA-256 of the public key (PKIX), for pinning
	Certificate []byte   // DER
}

func (d *Driver) certificateDir(id string) string {
	return filepath.Join(d.StateDir, "certificates", id)
}

// SelfSignedCertificate returns certificate id, making its key and a
// self-signed certificate first when there are none, or when rotate is set.
// Otherwise the existing ones are kept, so that clients that pin either
// keep working. keyType is ecdsa-p256 (the default) or rsa-2048.
func (d *Driver) SelfSignedCertificate(id, keyType string, dnsNames []string, rotate bool) (*CertificateKey, error) {
	if !validID(id) {
		return nil, fmt.Errorf("certificate ID %q is not a UUID", id)
	}
	d.certMu.Lock()
	defer d.certMu.Unlock()
	defer d.touch(id)
	dir := d.certificateDir(id)
	if !rotate {
		if c, err := readCertificate(dir); err == nil {
			return c, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	key, err := newKey(keyType)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(SelfSignedLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	if _, ok := key.(*rsa.PrivateKey); ok {
		tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	gid, err := d.engineGID()
	if err != nil {
		return nil, fmt.Errorf("engine user %s: %w", d.User, err)
	}
	if err := d.shareDir(filepath.Dir(dir), gid, certificatesDirMode); err != nil {
		return nil, err
	}
	if err := d.shareDir(dir, gid, certificateDirMode); err != nil {
		return nil, err
	}
	// The key first: a certificate without its key is never left behind.
	if err := writeShared(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), gid); err != nil {
		return nil, err
	}
	if err := writeShared(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), gid); err != nil {
		return nil, err
	}
	return describe(der)
}

func newKey(keyType string) (crypto.Signer, error) {
	switch keyType {
	case "", "ecdsa-p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa-2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	}
	return nil, fmt.Errorf("key type %q is not ecdsa-p256 or rsa-2048", keyType)
}

// readCertificate reads a certificate and checks that its key is there and
// belongs to it.
func readCertificate(dir string) (*CertificateKey, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, fmt.Errorf("%s: not PEM", dir)
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	pub, err := x509.MarshalPKIXPublicKey(key.(crypto.Signer).Public())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pub, cert.RawSubjectPublicKeyInfo) {
		return nil, fmt.Errorf("%s: the key does not belong to the certificate", dir)
	}
	return describe(cb.Bytes)
}

func describe(der []byte) (*CertificateKey, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CertificateKey{SPKISHA256: sha256.Sum256(cert.RawSubjectPublicKeyInfo), Certificate: der}, nil
}

// validID accepts a UUID in its usual form, which also keeps the ID from
// naming another path.
func validID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, c := range id {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
				return false
			}
		}
	}
	return true
}

// engineGID is the group of the engine's user, or -1 when the engine runs as
// the Agent's own user.
func (d *Driver) engineGID() (int, error) {
	if d.User == "" {
		return -1, nil
	}
	return lookupGID(d.User)
}

// The engine's group may enter the certificates directory, and read each
// certificate's directory as well: the engine watches that directory for
// new files and reloads a renewed chain without a restart, and the kernel
// lets a process watch only a directory it can read.
const (
	certificatesDirMode os.FileMode = 0o710
	certificateDirMode  os.FileMode = 0o750
)

// shareDir makes dir if needed, gives it the engine's group and sets its
// mode.
func (d *Driver) shareDir(dir string, gid int, mode os.FileMode) error {
	if err := os.MkdirAll(dir, mode); err != nil {
		return err
	}
	if err := os.Chown(dir, -1, gid); err != nil {
		return err
	}
	return os.Chmod(dir, mode)
}

// shareCertificateDirs gives every certificate directory under the state
// directory the engine's group and certificateDirMode, so that one made by
// an earlier Agent, as 0710, can be watched too. The engine sets its watches
// when it starts, so a running engine sees the change at its next start.
func (d *Driver) shareCertificateDirs(gid int) error {
	root := filepath.Join(d.StateDir, "certificates")
	ents, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := d.shareDir(root, gid, certificatesDirMode); err != nil {
		return err
	}
	for _, e := range ents {
		if !e.IsDir() || !validID(e.Name()) {
			continue
		}
		if err := d.shareDir(filepath.Join(root, e.Name()), gid, certificateDirMode); err != nil {
			return err
		}
	}
	return nil
}

// writeShared writes p atomically, readable by the Agent and the engine's
// group only.
func writeShared(p string, b []byte, gid int) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	if err := os.Chown(tmp, -1, gid); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o640); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}
