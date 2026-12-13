// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Certificates a CA signs: the control plane gets them signed and never
// holds the Host's key. CertificateRequest makes the key and a CSR, and
// InstallCertificate puts the chain the CA signed next to it. A key made
// for a certificate's next chain waits in key.next.pem until the chain
// arrives, so the pair the engine serves stays whole until then. In the
// shared mode the control plane holds the key and sends it with the chain.

const nextKeyFile = "key.next.pem"

// ServedCertificate is a certificate the engine's inbounds can serve: the
// one in cert.pem.
type ServedCertificate struct {
	ID       string
	Serial   string // hex
	NotAfter time.Time
}

// CertificateRequest returns a CSR for dnsNames and the SHA-256 of its
// public key. Unless rotate is set, it keeps a key it made for an earlier
// request whose chain has not arrived, else the key of the certificate in
// use. Otherwise it makes a new key, which the engine only gets with its
// chain.
func (d *Driver) CertificateRequest(id, keyType string, dnsNames []string, rotate bool) (csr []byte, spki [32]byte, err error) {
	if !validID(id) {
		return nil, spki, fmt.Errorf("certificate ID %q is not a UUID", id)
	}
	d.certMu.Lock()
	defer d.certMu.Unlock()
	defer d.touch(id)
	if len(dnsNames) == 0 || len(dnsNames) > 100 {
		return nil, spki, fmt.Errorf("a certificate needs 1 to 100 names, not %d", len(dnsNames))
	}
	for _, n := range dnsNames {
		if !validDNSName(n) {
			return nil, spki, fmt.Errorf("%q is not a DNS name", n)
		}
	}
	dir := d.certificateDir(id)
	gid, err := d.engineGID()
	if err != nil {
		return nil, spki, fmt.Errorf("engine user %s: %w", d.User, err)
	}
	if err := d.shareDir(filepath.Dir(dir), gid, certificatesDirMode); err != nil {
		return nil, spki, err
	}
	if err := d.shareDir(dir, gid, certificateDirMode); err != nil {
		return nil, spki, err
	}
	var key crypto.Signer
	if !rotate {
		for _, f := range []string{nextKeyFile, "key.pem"} {
			k, err := readKey(filepath.Join(dir, f))
			if err == nil {
				key = k
				break
			}
			if !errors.Is(err, os.ErrNotExist) {
				return nil, spki, err
			}
		}
	}
	if key == nil {
		if key, err = newKey(keyType); err != nil {
			return nil, spki, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, spki, err
		}
		if err := writeShared(filepath.Join(dir, nextKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), gid); err != nil {
			return nil, spki, err
		}
	}
	if csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: dnsNames}, key); err != nil {
		return nil, spki, err
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, spki, err
	}
	return csr, sha256.Sum256(pub), nil
}

// InstallCertificate installs certificate id's chain, leaf first. keyPEM
// is its key in the shared mode; without it the key is the one
// CertificateRequest made, or the one in use for a renewal that kept it.
// The engine reloads the files without a restart, so connections stay up:
// it watches the certificate's directory, reads each file when it changes
// and keeps the pair it has while the two do not match. CheckServed tells
// whether it did.
func (d *Driver) InstallCertificate(id string, chainPEM, keyPEM []byte) (*ServedCertificate, error) {
	if !validID(id) {
		return nil, fmt.Errorf("certificate ID %q is not a UUID", id)
	}
	d.certMu.Lock()
	defer d.certMu.Unlock()
	defer d.touch(id)
	chain, leaf, err := parseChain(chainPEM)
	if err != nil {
		return nil, err
	}
	dir := d.certificateDir(id)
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
	var keyFile []byte // a key to write
	promote := false   // key.next.pem becomes key.pem
	if len(keyPEM) > 0 {
		k, err := parseKey(keyPEM)
		if err != nil {
			return nil, fmt.Errorf("the key: %w", err)
		}
		if !keyFits(k, leaf) {
			return nil, errors.New("the key does not belong to the certificate")
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, err
		}
		keyFile = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	} else {
		next, err := readKey(filepath.Join(dir, nextKeyFile))
		switch {
		case err == nil && keyFits(next, leaf):
			promote = true
		case err != nil && !errors.Is(err, os.ErrNotExist):
			return nil, err
		default:
			cur, err := readKey(filepath.Join(dir, "key.pem"))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			if err != nil || !keyFits(cur, leaf) {
				return nil, errors.New("the certificate is not for a key this Host made")
			}
		}
	}
	// The key first, then the chain, so that a certificate is never left
	// without its key.
	if keyFile != nil {
		if err := writeShared(filepath.Join(dir, "key.pem"), keyFile, gid); err != nil {
			return nil, err
		}
	}
	if promote {
		if err := os.Rename(filepath.Join(dir, nextKeyFile), filepath.Join(dir, "key.pem")); err != nil {
			return nil, err
		}
	}
	if err := writeShared(filepath.Join(dir, "cert.pem"), chain, gid); err != nil {
		return nil, err
	}
	if keyFile != nil {
		// A key from an earlier request is not for this chain.
		os.Remove(filepath.Join(dir, nextKeyFile))
	}
	return served(id, leaf), nil
}

// ServedCertificates lists the certificates under the state directory
// with their key, in ID order.
func (d *Driver) ServedCertificates() ([]ServedCertificate, error) {
	d.certMu.Lock()
	defer d.certMu.Unlock()
	root := filepath.Join(d.StateDir, "certificates")
	ents, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []ServedCertificate
	for _, e := range ents {
		if !e.IsDir() || !validID(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, e.Name(), "cert.pem"))
		if err != nil {
			continue // a key waiting for its first chain
		}
		_, leaf, err := parseChain(b)
		if err != nil {
			continue
		}
		out = append(out, *served(e.Name(), leaf))
	}
	slices.SortFunc(out, func(a, b ServedCertificate) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func served(id string, leaf *x509.Certificate) *ServedCertificate {
	return &ServedCertificate{ID: id, Serial: hex.EncodeToString(leaf.SerialNumber.Bytes()), NotAfter: leaf.NotAfter}
}

// parseChain returns the certificates of a PEM chain, re-encoded without
// anything else that was in it, and the first, the leaf.
func parseChain(chainPEM []byte) ([]byte, *x509.Certificate, error) {
	var out bytes.Buffer
	var leaf *x509.Certificate
	rest := chainPEM
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("the chain holds a %s; only certificates belong in it", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, nil, err
		}
		if leaf == nil {
			leaf = c
		}
		pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes})
	}
	if leaf == nil {
		return nil, nil, errors.New("the chain holds no certificate")
	}
	return out.Bytes(), leaf, nil
}

func readKey(p string) (crypto.Signer, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	k, err := parseKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return k, nil
}

// parseKey reads a PEM private key: PKCS #8, or the older EC and RSA forms
// an uploaded key may come in.
func parseKey(b []byte) (crypto.Signer, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("not a PEM key")
	}
	var k any
	var err error
	switch blk.Type {
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(blk.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	default:
		k, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	}
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("a %T key can't sign", k)
	}
	return s, nil
}

func keyFits(k crypto.Signer, leaf *x509.Certificate) bool {
	pub, err := x509.MarshalPKIXPublicKey(k.Public())
	return err == nil && bytes.Equal(pub, leaf.RawSubjectPublicKeyInfo)
}

// validDNSName accepts a DNS name, with at most a leading wildcard label.
func validDNSName(n string) bool {
	n = strings.TrimPrefix(n, "*.")
	if n == "" || len(n) > 253 {
		return false
	}
	for _, l := range strings.Split(n, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
