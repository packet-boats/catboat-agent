// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package identity holds the Agent's key, certificate and the pinned control
// plane CA, and builds the TLS configurations for enrollment and control.
package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	keyFile  = "agent.key"
	certFile = "agent.crt"
	caFile   = "ca.crt"
)

// Fingerprint is the lowercase hex SHA-256 of a certificate's DER bytes.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// NormalizeFingerprint accepts hex with or without colons and a "sha256:" prefix.
func NormalizeFingerprint(s string) string {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "sha256:")
	return strings.ReplaceAll(s, ":", "")
}

// NewKey creates the Agent's private key. It never leaves the Host.
func NewKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// CSR builds a certificate request. The control plane sets the identity; the
// subject here is informational.
func CSR(key *ecdsa.PrivateKey, hostname string) ([]byte, error) {
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: hostname},
	}, key)
}

// PinnedCAConfig verifies the server against the CA whose fingerprint was
// given in the install command. The CA is taken from the handshake but only
// trusted when its fingerprint matches; there is no trust on first use.
func PinnedCAConfig(serverName, fingerprint string, onCA func(*x509.Certificate)) *tls.Config {
	want := NormalizeFingerprint(fingerprint)
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         serverName,
		InsecureSkipVerify: true, // replaced by VerifyPeerCertificate below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("server sent no certificate")
			}
			var ca *x509.Certificate
			for _, der := range raw[1:] {
				if Fingerprint(der) == want {
					c, err := x509.ParseCertificate(der)
					if err != nil {
						return err
					}
					ca = c
				}
			}
			if ca == nil {
				return errors.New("control plane CA does not match the pinned fingerprint")
			}
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			pool := x509.NewCertPool()
			pool.AddCert(ca)
			if _, err := leaf.Verify(x509.VerifyOptions{
				Roots:     pool,
				DNSName:   serverName,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}); err != nil {
				return fmt.Errorf("server certificate: %w", err)
			}
			if onCA != nil {
				onCA(ca)
			}
			return nil
		},
	}
}

// Store is the identity material in the Agent's state directory.
type Store struct {
	Dir string
}

func (s Store) path(name string) string { return filepath.Join(s.Dir, name) }

func (s Store) Exists() bool {
	_, err := os.Stat(s.path(certFile))
	return err == nil
}

func (s Store) Save(key *ecdsa.PrivateKey, certDER []byte, caDER []byte) error {
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := writePEM(s.path(keyFile), "EC PRIVATE KEY", kb, 0o600); err != nil {
		return err
	}
	if err := writePEM(s.path(certFile), "CERTIFICATE", certDER, 0o644); err != nil {
		return err
	}
	if caDER != nil {
		return writePEM(s.path(caFile), "CERTIFICATE", caDER, 0o644)
	}
	return nil
}

func (s Store) Key() (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(s.path(keyFile))
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("agent.key is not PEM")
	}
	return x509.ParseECPrivateKey(blk.Bytes)
}

func (s Store) Certificate() (*x509.Certificate, error) { return readCert(s.path(certFile)) }
func (s Store) CA() (*x509.Certificate, error)          { return readCert(s.path(caFile)) }

// ClientTLS is the mTLS configuration for AgentControl.
func (s Store) ClientTLS(serverName string) (*tls.Config, error) {
	ca, err := s.CA()
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: serverName,
		RootCAs:    pool,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			// Read from disk each time so a renewed certificate is used on reconnect.
			c, err := tls.LoadX509KeyPair(s.path(certFile), s.path(keyFile))
			return &c, err
		},
	}, nil
}

// NeedsRenewal reports whether more than half of the certificate's lifetime has passed.
func (s Store) NeedsRenewal(now time.Time) bool {
	c, err := s.Certificate()
	if err != nil {
		return false
	}
	half := c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) / 2)
	return now.After(half)
}

func readCert(p string) (*x509.Certificate, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s is not PEM", filepath.Base(p))
	}
	return x509.ParseCertificate(blk.Bytes)
}

func writePEM(p, typ string, der []byte, mode os.FileMode) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
