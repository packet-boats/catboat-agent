// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// keyPair signs a key for names and returns it as a tls.Certificate, with
// its chain and hex serial.
func (ca *testCA) keyPair(t *testing.T, names []string) (tls.Certificate, []byte, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	chain, serial := ca.sign(t, key.Public(), names)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := tls.X509KeyPair(chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	return kp, chain, serial
}

// runConfig makes the running configuration hold inbounds.
func runConfig(t *testing.T, d *Driver, inbounds ...map[string]any) {
	t.Helper()
	rel := filepath.Join(d.StateDir, "releases", "1-test")
	if err := os.MkdirAll(rel, 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"inbounds": inbounds})
	if err := os.WriteFile(filepath.Join(rel, "config.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	os.Remove(d.currentLink())
	if err := os.Symlink(rel, d.currentLink()); err != nil {
		t.Fatal(err)
	}
}

func entry(typ, tag, listen string, port int, certPath string) map[string]any {
	return map[string]any{"type": typ, "tag": tag, "listen": listen, "listen_port": port,
		"tls": map[string]any{"enabled": true, "alpn": []string{map[string]string{"trojan": "http/1.1", "hysteria2": "h3"}[typ]},
			"certificate_path": certPath, "key_path": filepath.Join(filepath.Dir(certPath), "key.pem")}}
}

func TestCertificateListeners(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	ca := newTestCA(t)
	_, chain, _ := ca.keyPair(t, []string{"h2.example.com"})
	dir := filepath.Join(d.StateDir, "certificates", certID)
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "cert.pem"), chain, 0o600)
	other := "0b9a3e0c-7d6e-4c45-9b1f-2f6f0b1c2d3e"
	obfs := entry("hysteria2", "in-obfs", "::", 4443, "certificates/"+certID+"/cert.pem")
	obfs["obfs"] = map[string]any{"type": "salamander", "password": "x"}
	named := entry("trojan", "in-named", "10.0.0.5", 8443, filepath.Join(d.StateDir, "certificates", certID, "cert.pem"))
	named["tls"].(map[string]any)["server_name"] = "edge.example.com"
	runConfig(t, d,
		entry("trojan", "in-trojan", "::", 443, "certificates/"+certID+"/cert.pem"),
		entry("hysteria2", "in-h2", "0.0.0.0", 443, "certificates/"+certID+"/cert.pem"),
		entry("trojan", "in-other", "::", 9443, "certificates/"+other+"/cert.pem"),
		obfs, named,
		map[string]any{"type": "shadowsocks", "tag": "in-ss", "listen": "::", "listen_port": 8388})

	ls, err := d.CertificateListeners(certID)
	if err != nil {
		t.Fatal(err)
	}
	want := []CertificateListener{
		{Tag: "in-trojan", Type: "trojan", Address: "127.0.0.1:443", ServerName: "h2.example.com", ALPN: []string{"http/1.1"}},
		{Tag: "in-h2", Type: "hysteria2", Address: "127.0.0.1:443", ServerName: "h2.example.com", ALPN: []string{"h3"}, QUIC: true},
		{Tag: "in-named", Type: "trojan", Address: "10.0.0.5:8443", ServerName: "edge.example.com", ALPN: []string{"http/1.1"}},
	}
	if fmt.Sprint(ls) != fmt.Sprint(want) {
		t.Errorf("listeners\n got %v\nwant %v", ls, want)
	}
	if ls, err := d.CertificateListeners(other); err != nil || len(ls) != 1 || ls[0].Tag != "in-other" {
		t.Errorf("the other certificate's listeners: %v, %v", ls, err)
	}

	// No running configuration: nothing to ask.
	os.Remove(d.currentLink())
	if ls, err := d.CertificateListeners(certID); err != nil || len(ls) != 0 {
		t.Errorf("without a configuration: %v, %v", ls, err)
	}
}

// TestCheckServed runs a TLS listener over TCP and one over QUIC, as the
// engine's Trojan and Hysteria2 entries are, and checks the serial each
// presents.
func TestCheckServed(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	ca := newTestCA(t)
	names := []string{"h2.example.com"}
	oldKP, _, oldSerial := ca.keyPair(t, names)
	_, newChain, newSerial := ca.keyPair(t, names)
	dir := filepath.Join(d.StateDir, "certificates", certID)
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "cert.pem"), newChain, 0o600)

	// The listeners present the old certificate, as an engine that didn't
	// reload would.
	tl, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{oldKP}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	ql, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{oldKP}, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ql.Close()
	go func() {
		for {
			c, err := ql.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { time.Sleep(100 * time.Millisecond); c.CloseWithError(0, "") }()
		}
	}()
	tcpPort := tl.Addr().(*net.TCPAddr).Port
	quicPort := ql.Addr().(*net.UDPAddr).Port
	runConfig(t, d,
		entry("trojan", "in-trojan", "127.0.0.1", tcpPort, "certificates/"+certID+"/cert.pem"),
		entry("hysteria2", "in-h2", "::", quicPort, "certificates/"+certID+"/cert.pem"))

	ctx := context.Background()
	n, bad, err := d.CheckServed(ctx, certID, oldSerial)
	if err != nil || n != 2 || len(bad) != 0 {
		t.Fatalf("the serial the listeners present: %d asked, %v, %v", n, bad, err)
	}
	n, bad, err = d.CheckServed(ctx, certID, newSerial)
	if err != nil || n != 2 || len(bad) != 2 {
		t.Fatalf("a serial they don't present: %d asked, %v, %v", n, bad, err)
	}
	for _, b := range bad {
		if b.Err != nil || b.Serial != oldSerial {
			t.Errorf("%s: presented %q, %v; want %s", b.Listener.Tag, b.Serial, b.Err, oldSerial)
		}
	}
	if bad[1].Listener.Tag != "in-h2" || !bad[1].Listener.QUIC {
		t.Errorf("the QUIC listener: %+v", bad[1].Listener)
	}

	// A listener that doesn't answer is named with the reason, not a serial.
	free, _ := net.Listen("tcp", "127.0.0.1:0")
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()
	runConfig(t, d, entry("trojan", "in-gone", "127.0.0.1", port, "certificates/"+certID+"/cert.pem"))
	if _, bad, err := d.CheckServed(ctx, certID, newSerial); err != nil || len(bad) != 1 || bad[0].Err == nil {
		t.Errorf("a closed port: %v, %v", bad, err)
	}
	if _, _, err := d.CheckServed(ctx, certID, "not hex"); err == nil {
		t.Error("a serial that isn't hex was taken")
	}
}

func TestShareCertificateDirs(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	root := filepath.Join(d.StateDir, "certificates")
	old := filepath.Join(root, certID)
	if err := os.MkdirAll(old, 0o710); err != nil {
		t.Fatal(err)
	}
	os.Chmod(root, 0o710)
	os.Chmod(old, 0o710)
	stray := filepath.Join(root, "not-a-certificate")
	os.MkdirAll(stray, 0o700)
	if err := d.shareCertificateDirs(-1); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{root: 0o710, old: 0o750, stray: 0o700} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v, want %v", p, fi.Mode().Perm(), want)
		}
	}
	// No certificates yet: nothing to do.
	if err := (&Driver{StateDir: t.TempDir()}).shareCertificateDirs(-1); err != nil {
		t.Error(err)
	}
}

// The real engine, as its own user, reloads a renewed certificate in place
// when the Agent installs it: a new handshake gets the new chain, and the
// engine isn't restarted. It needs root, CATBOAT_TEST_ENGINE_USER and
// CATBOAT_TEST_SINGBOX, and is skipped otherwise.
func TestDriverServesRenewedCertificate(t *testing.T) {
	name := os.Getenv("CATBOAT_TEST_ENGINE_USER")
	if os.Geteuid() != 0 || name == "" {
		t.Skip("needs root and CATBOAT_TEST_ENGINE_USER")
	}
	d, v := testDriver(t)
	d.User = name
	os.Chmod(filepath.Dir(d.StateDir), 0o755)
	ca := newTestCA(t)
	names := []string{"h2.example.com"}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	chain1, serial1 := ca.sign(t, key.Public(), names)
	if _, err := d.InstallCertificate(certID, chain1, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		t.Fatal(err)
	}
	tcp, udp := freePort(t), freePort(t)
	tlsOf := func(alpn string) string {
		return fmt.Sprintf(`{"enabled":true,"alpn":[%q],"certificate_path":"certificates/%s/cert.pem","key_path":"certificates/%s/key.pem"}`, alpn, certID, certID)
	}
	cfg := []byte(fmt.Sprintf(`{"log":{"level":"info"},
"inbounds":[
 {"type":"trojan","tag":"in-trojan","listen":"127.0.0.1","listen_port":%d,"users":[{"name":"u","password":"p"}],"tls":%s},
 {"type":"hysteria2","tag":"in-h2","listen":"127.0.0.1","listen_port":%d,"users":[{"name":"u","password":"p"}],"tls":%s}],
"route":{"rules":[{"network":["tcp","udp"],"action":"reject"}]}}`, tcp, tlsOf("http/1.1"), udp, tlsOf("h3")))
	deploy(t, d, release(1, v, cfg), cfg)
	_, pid, _ := d.Running()
	ctx := context.Background()
	ready := false
	for i := 0; i < 50 && !ready; i++ {
		n, bad, err := d.CheckServed(ctx, certID, serial1)
		ready = err == nil && n == 2 && len(bad) == 0
		if !ready {
			time.Sleep(200 * time.Millisecond)
		}
	}
	if !ready {
		t.Fatal("the engine doesn't serve the first certificate on both listeners")
	}
	if fi, err := os.Stat(filepath.Join(d.StateDir, "certificates", certID)); err != nil || fi.Mode().Perm() != certificateDirMode {
		t.Fatalf("the certificate's directory: %v, %v", fi.Mode().Perm(), err)
	}

	// The renewal keeps the key, as an ACME renewal does by default.
	chain2, serial2 := ca.sign(t, key.Public(), names)
	if _, err := d.InstallCertificate(certID, chain2, nil); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	served := map[string]time.Duration{}
	for time.Since(start) < 10*time.Second && len(served) < 2 {
		_, bad, err := d.CheckServed(ctx, certID, serial2)
		if err != nil {
			t.Fatal(err)
		}
		for _, tag := range []string{"in-trojan", "in-h2"} {
			if _, ok := served[tag]; !ok && !slices.ContainsFunc(bad, func(b ServedMismatch) bool { return b.Listener.Tag == tag }) {
				served[tag] = time.Since(start)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	log, _ := os.ReadFile(d.engineLog())
	if strings.Contains(string(log), "permission denied") {
		t.Errorf("the engine couldn't watch something:\n%s", log)
	}
	for _, l := range []struct{ tag, kind string }{{"in-trojan", "TLS"}, {"in-h2", "QUIC"}} {
		if took, ok := served[l.tag]; ok {
			t.Logf("the %s listener presents the renewed certificate after %v", l.kind, took.Round(10*time.Millisecond))
		} else {
			t.Errorf("the %s listener still presents the old certificate after 10 s", l.kind)
		}
	}
	if _, now, _ := d.Running(); now != pid {
		t.Errorf("the engine was restarted: pid %d, was %d", now, pid)
	}
}
