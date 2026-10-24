// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert, key, pool}
}

func (ca *testCA) leaf(t *testing.T, names ...string) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serve runs a TLS server that completes handshakes and closes, and
// returns its address.
func serve(t *testing.T, cfg *tls.Config) string {
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return l.Addr().String()
}

// site is a good site: TLS 1.3 with X25519, HTTP/2, a certificate for
// www.example.test.
func site(t *testing.T, ca *testCA, edit func(*tls.Config)) string {
	cfg := &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, "www.example.test")}, NextProtos: []string{"h2", "http/1.1"}}
	if edit != nil {
		edit(cfg)
	}
	return serve(t, cfg)
}

func TestRealityGoodSite(t *testing.T) {
	ca := newTestCA(t)
	addr := site(t, ca, nil)
	r := Reality(context.Background(), RealityTarget{ServerName: "www.example.test", Address: addr,
		UnrelatedNames: []string{"www.other.test", "cdn.example.test"}}, "", ca.pool)
	if !r.OK() {
		t.Fatalf("good site failed: %+v", r)
	}
	if r.Handshake <= 0 || len(r.Addresses) != 1 || r.Addresses[0] != addr {
		t.Fatalf("handshake %v, addresses %v", r.Handshake, r.Addresses)
	}
}

func TestRealityFailures(t *testing.T) {
	ca := newTestCA(t)
	cases := []struct {
		name string
		edit func(*tls.Config)
		bad  func(RealityResult) error
		good func(RealityResult) []error
	}{
		{"tls12", func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
			func(r RealityResult) error { return r.TLS13 },
			func(r RealityResult) []error { return []error{r.TCPConnect, r.H2, r.Certificate, r.SharedAddress} }},
		{"no x25519", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} },
			func(r RealityResult) error { return r.X25519 },
			func(r RealityResult) []error { return []error{r.TLS13, r.H2, r.Certificate} }},
		{"no h2", func(c *tls.Config) { c.NextProtos = []string{"http/1.1"} },
			func(r RealityResult) error { return r.H2 },
			func(r RealityResult) []error { return []error{r.TLS13, r.X25519, r.Certificate, r.HandshakeError} }},
		{"wrong name", func(c *tls.Config) { c.Certificates = []tls.Certificate{ca.leaf(t, "www.elsewhere.test")} },
			func(r RealityResult) error { return r.Certificate },
			func(r RealityResult) []error { return []error{r.TLS13, r.X25519, r.H2} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr := site(t, ca, c.edit)
			r := Reality(context.Background(), RealityTarget{ServerName: "www.example.test", Address: addr}, "", ca.pool)
			if r.OK() || c.bad(r) == nil {
				t.Fatalf("expected a failure: %+v", r)
			}
			for i, err := range c.good(r) {
				if err != nil {
					t.Errorf("property %d failed too: %v", i, err)
				}
			}
		})
	}
}

func TestRealityUntrusted(t *testing.T) {
	ca, other := newTestCA(t), newTestCA(t)
	addr := site(t, ca, nil)
	r := Reality(context.Background(), RealityTarget{ServerName: "www.example.test", Address: addr}, "", other.pool)
	if r.Certificate == nil {
		t.Fatal("a certificate from an untrusted CA passed")
	}
}

func TestRealitySharedAddress(t *testing.T) {
	ca := newTestCA(t)
	own, cdn := ca.leaf(t, "www.example.test"), ca.leaf(t, "www.other.test")
	addr := site(t, ca, func(c *tls.Config) {
		c.Certificates = nil
		c.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName == "www.other.test" {
				return &cdn, nil
			}
			return &own, nil
		}
	})
	r := Reality(context.Background(), RealityTarget{ServerName: "www.example.test", Address: addr,
		UnrelatedNames: []string{"www.third.test", "www.other.test", "WWW.OTHER.TEST."}}, "", ca.pool)
	if r.SharedAddress == nil || !slices.Equal(r.SharedNames, []string{"www.other.test"}) {
		t.Fatalf("shared address not found: %v %v", r.SharedAddress, r.SharedNames)
	}
	if r.TLS13 != nil || r.Certificate != nil {
		t.Fatalf("other properties failed: %+v", r)
	}
	// A name of the site's own registrable domain is the same site.
	r = Reality(context.Background(), RealityTarget{ServerName: "other.test", Address: addr,
		UnrelatedNames: []string{"www.other.test"}}, "", ca.pool)
	if r.SharedAddress != nil {
		t.Fatalf("own domain counted as shared: %v", r.SharedAddress)
	}
}

func TestRealityUnreachable(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	r := Reality(context.Background(), RealityTarget{ServerName: "www.example.test", Address: addr}, "", nil)
	if r.TCPConnect == nil || r.TLS13 == nil || r.SharedAddress == nil || r.OK() {
		t.Fatalf("unreachable site passed: %+v", r)
	}
}
