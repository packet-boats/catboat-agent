// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// testCA signs CSRs and keys for the tests, as an ACME CA would.
type testCA struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	serial int64
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Catboat test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, serial: 0x100}
}

// sign returns a chain, leaf first, for pub and its leaf's hex serial.
func (ca *testCA) sign(t *testing.T, pub any, names []string) ([]byte, string) {
	t.Helper()
	ca.serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(ca.serial), DNSNames: names, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(90 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})...)
	return chain, hex.EncodeToString(big.NewInt(ca.serial).Bytes())
}

func (ca *testCA) signCSR(t *testing.T, der []byte) ([]byte, string) {
	t.Helper()
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("CSR: %v", err)
	}
	return ca.sign(t, csr.PublicKey, csr.DNSNames)
}

func servedSerial(t *testing.T, d *Driver, id string) string {
	t.Helper()
	list, err := d.ServedCertificates()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range list {
		if c.ID == id {
			return c.Serial
		}
	}
	return ""
}

func TestCertificateRequestAndInstall(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	ca := newTestCA(t)
	names := []string{"edge.example.com", "*.example.net"}
	dir := filepath.Join(d.StateDir, "certificates", certID)

	csr1, spki1, err := d.CertificateRequest(certID, "", names, false)
	if err != nil {
		t.Fatal(err)
	}
	req, err := x509.ParseCertificateRequest(csr1)
	if err != nil || !slices.Equal(req.DNSNames, names) {
		t.Fatalf("CSR names %v: %v", req.DNSNames, err)
	}
	// The key waits for its chain; the engine has nothing yet.
	if _, err := os.Stat(filepath.Join(dir, "key.pem")); !os.IsNotExist(err) {
		t.Fatal("key.pem exists before the chain")
	}
	if _, spki, err := d.CertificateRequest(certID, "", names, false); err != nil || spki != spki1 {
		t.Fatalf("asked again: %v; the key changed", err)
	}
	chain1, serial1 := ca.signCSR(t, csr1)
	got, err := d.InstallCertificate(certID, chain1, nil)
	if err != nil || got.Serial != serial1 {
		t.Fatalf("install: %v, %v", got, err)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, nextKeyFile)); !os.IsNotExist(err) {
		t.Error("the waiting key is still there")
	}
	for _, f := range []string{"key.pem", "cert.pem"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: mode %v, %v", f, fi.Mode().Perm(), err)
		}
	}

	// A renewal from the saved CSR keeps the key in use.
	chain2, serial2 := ca.signCSR(t, csr1)
	if _, err := d.InstallCertificate(certID, chain2, nil); err != nil || servedSerial(t, d, certID) != serial2 {
		t.Fatalf("renewal: %v", err)
	}

	// A new key waits beside the pair in use; a renewal of the old one
	// still installs meanwhile, and the new chain takes the new key.
	csr3, spki3, err := d.CertificateRequest(certID, "", names, true)
	if err != nil || spki3 == spki1 {
		t.Fatalf("rotate: %v", err)
	}
	keyBefore, _ := os.ReadFile(filepath.Join(dir, "key.pem"))
	chain4, _ := ca.signCSR(t, csr1)
	if _, err := d.InstallCertificate(certID, chain4, nil); err != nil {
		t.Fatalf("renewal while a new key waits: %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "key.pem")); !bytes.Equal(after, keyBefore) {
		t.Fatal("the key in use changed before its chain came")
	}
	chain3, serial3 := ca.signCSR(t, csr3)
	if _, err := d.InstallCertificate(certID, chain3, nil); err != nil || servedSerial(t, d, certID) != serial3 {
		t.Fatalf("new key's chain: %v", err)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")); err != nil {
		t.Fatal(err)
	}

	// A chain for some other key is refused, and nothing changes.
	stranger, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bad, _ := ca.sign(t, stranger.Public(), names)
	if _, err := d.InstallCertificate(certID, bad, nil); err == nil {
		t.Fatal("a chain for a key this Host didn't make was installed")
	}
	if servedSerial(t, d, certID) != serial3 {
		t.Fatal("the refused chain replaced the one in use")
	}
	// So is a chain with a key in it.
	der, _ := x509.MarshalECPrivateKey(stranger)
	withKey := append(append([]byte{}, chain3...), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})...)
	if _, err := d.InstallCertificate(certID, withKey, nil); err == nil {
		t.Fatal("a chain holding a key was installed")
	}
	if _, _, err := d.CertificateRequest("../x", "", names, false); err == nil {
		t.Error("a bad ID was taken")
	}
	if _, _, err := d.CertificateRequest(certID, "", []string{"no spaces.example.com"}, false); err == nil {
		t.Error("a bad name was taken")
	}
}

// In the shared mode the key comes with the chain, in whatever form the
// operator uploaded it.
func TestInstallSharedCertificate(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	ca := newTestCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	chain, serial := ca.sign(t, key.Public(), []string{"*.example.com"})
	der, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if _, err := d.InstallCertificate(certID, chain, keyPEM); err != nil || servedSerial(t, d, certID) != serial {
		t.Fatalf("shared: %v", err)
	}
	dir := filepath.Join(d.StateDir, "certificates", certID)
	kp, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil || len(kp.Certificate) != 2 {
		t.Fatalf("pair: %v (%d certificates)", err, len(kp.Certificate))
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ = x509.MarshalPKCS8PrivateKey(other)
	if _, err := d.InstallCertificate(certID, chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Fatal("a key that isn't the certificate's was installed")
	}
}

// The engine serves a renewed chain to new handshakes within seconds,
// without a restart, so connections stay up.
func TestDriverReloadsInstalledCertificate(t *testing.T) {
	d, v := testDriver(t)
	ca := newTestCA(t)
	names := []string{"edge.example.com"}
	csr, _, err := d.CertificateRequest(certID, "", names, false)
	if err != nil {
		t.Fatal(err)
	}
	chain, serial := ca.signCSR(t, csr)
	if _, err := d.InstallCertificate(certID, chain, nil); err != nil {
		t.Fatal(err)
	}
	p := freePort(t)
	cfg := []byte(fmt.Sprintf(`{"log":{"level":"warn"},
"inbounds":[{"type":"trojan","tag":"in","listen":"127.0.0.1","listen_port":%d,"users":[{"name":"a","password":"pw"}],
  "tls":{"enabled":true,"alpn":["http/1.1"],"certificate_path":"certificates/%s/cert.pem","key_path":"certificates/%s/key.pem"}}],
"route":{"rules":[{"network":["tcp","udp"],"action":"reject"}]}}`, p, certID, certID))
	deploy(t, d, release(1, v, cfg), cfg)
	_, pid, _ := d.Running()

	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	handshake := func() string {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", p),
			&tls.Config{ServerName: names[0], RootCAs: roots, NextProtos: []string{"http/1.1"}})
		if err != nil {
			return "error: " + err.Error()
		}
		defer c.Close()
		return hex.EncodeToString(c.ConnectionState().PeerCertificates[0].SerialNumber.Bytes())
	}
	if got := handshake(); got != serial {
		t.Fatalf("first handshake: %s, want %s", got, serial)
	}
	held, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p), &tls.Config{ServerName: names[0], RootCAs: roots, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	// A new key, as after a revocation: the engine swaps the pair whole.
	csr2, _, err := d.CertificateRequest(certID, "", names, true)
	if err != nil {
		t.Fatal(err)
	}
	chain2, serial2 := ca.signCSR(t, csr2)
	if _, err := d.InstallCertificate(certID, chain2, nil); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	got := handshake()
	for got != serial2 && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		got = handshake()
	}
	if got != serial2 {
		t.Fatalf("after the install new handshakes get %s, want %s", got, serial2)
	}
	if _, pid2, _ := d.Running(); pid2 != pid {
		t.Fatalf("the engine restarted (pid %d, then %d)", pid, pid2)
	}
	// The connection made before the install is still open: the engine
	// reads from it until it times out, without closing it now.
	held.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := held.Read(make([]byte, 1)); err == nil || !isTimeout(err) {
		t.Fatalf("the connection made before the install: %v, want it still open", err)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
