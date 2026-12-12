// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/packet-boats/catboat-agent/internal/clock"
)

// Certificate IDs for the removal tests.
const (
	certA = "0a000000-0000-4000-8000-00000000000a"
	certB = "0b000000-0000-4000-8000-00000000000b"
	certC = "0c000000-0000-4000-8000-00000000000c"
	certD = "0d000000-0000-4000-8000-00000000000d"
	certE = "0e000000-0000-4000-8000-00000000000e"
)

// tlsConfig is a configuration with a Trojan inbound per certificate,
// naming its files as the control plane does.
func tlsConfig(port int, ids ...string) []byte {
	var ins []string
	for i, id := range ids {
		ins = append(ins, fmt.Sprintf(`{"type":"trojan","tag":"t%d","listen":"127.0.0.1","listen_port":%d,
"users":[{"name":"u","password":"p"}],
"tls":{"enabled":true,"alpn":["http/1.1"],"certificate_path":"certificates/%s/cert.pem","key_path":"certificates/%s/key.pem"}}`,
			i, port+i, id, id))
	}
	return []byte(fmt.Sprintf(`{"log":{"level":"warn"},"inbounds":[%s],
"route":{"rules":[{"network":["tcp","udp"],"action":"reject"}]}}`, strings.Join(ins, ",")))
}

// stage writes a prepared release without checking it, as Prepare leaves
// it, and returns it with its directory.
func stage(t *testing.T, d *Driver, rev uint64, cfg []byte) (Release, string) {
	t.Helper()
	rel := release(rev, "1.14.9", cfg)
	dir := filepath.Join(d.releasesDir(), releaseName(rev, rel.ConfigDigest))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), fmt.Appendf(nil, `{"revision":%d,"config_digest":%q}`, rev, rel.ConfigDigest), 0o600); err != nil {
		t.Fatal(err)
	}
	return rel, dir
}

// run points "current" at a release as Activate does, without an engine.
func run(t *testing.T, d *Driver, rel Release, dir string) {
	t.Helper()
	if err := swapLink(d.currentLink(), dir); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.running = &rel
	d.mu.Unlock()
}

// commit runs a release and marks it last-known-good.
func commit(t *testing.T, d *Driver, rel Release, dir string) {
	t.Helper()
	run(t, d, rel, dir)
	if err := d.Commit(rel.Revision); err != nil {
		t.Fatal(err)
	}
}

// settle forgets which certificates were made lately, as if they were
// made long ago.
func settle(d *Driver) {
	d.certMu.Lock()
	clear(d.pending)
	d.certMu.Unlock()
}

// advance moves the Agent's clock forward until the test ends.
func advance(t *testing.T, by time.Duration) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "clock-offset")
	if err := os.WriteFile(f, []byte(by.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	clock.UseOffsetFile(f)
	t.Cleanup(func() { clock.UseOffsetFile("") })
}

func selfSigned(t *testing.T, d *Driver, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if _, err := d.SelfSignedCertificate(id, "", nil, false); err != nil {
			t.Fatal(err)
		}
	}
}

func certDir(d *Driver, id string) string { return filepath.Join(d.StateDir, "certificates", id) }

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func remove(t *testing.T, d *Driver, keep ...string) []string {
	t.Helper()
	got, err := d.RemoveCertificates(keep)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, c := range got {
		if c.Err != nil {
			t.Errorf("%s: %v", c.ID, c.Err)
		}
		ids = append(ids, c.ID)
	}
	return ids
}

// Every certificate that is neither kept nor named is removed, whether it
// has a chain or only a key waiting for one, and is no longer listed.
func TestRemoveCertificates(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	if got := remove(t, d); got != nil {
		t.Fatalf("nothing to remove: %v", got)
	}
	selfSigned(t, d, certA, certB)
	if _, _, err := d.CertificateRequest(certC, "", []string{"edge.example.com"}, false); err != nil {
		t.Fatal(err)
	}
	ca := newTestCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	chain, serial := ca.sign(t, key.Public(), []string{"*.example.com"})
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	if _, err := d.InstallCertificate(certD, chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		t.Fatal(err)
	}
	settle(d)

	got, err := d.RemoveCertificates([]string{strings.ToUpper(certB)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].ID != certA || got[1].ID != certC || got[2].ID != certD {
		t.Fatalf("removed %+v, want %s, %s and %s", got, certA, certC, certD)
	}
	if got[0].Serial == "" || got[0].NotAfter.IsZero() || got[0].Err != nil {
		t.Errorf("a self-signed certificate: %+v", got[0])
	}
	if got[1].Serial != "" || !got[1].NotAfter.IsZero() || got[1].Err != nil {
		t.Errorf("a key without its chain: %+v", got[1])
	}
	if got[2].Serial != serial || got[2].Err != nil {
		t.Errorf("a shared certificate: %+v, want serial %s", got[2], serial)
	}
	for _, id := range []string{certA, certC, certD} {
		if exists(certDir(d, id)) {
			t.Errorf("%s is still there", id)
		}
	}
	if _, err := os.Stat(filepath.Join(certDir(d, certB), "key.pem")); err != nil {
		t.Errorf("the kept certificate: %v", err)
	}
	list, _ := d.ServedCertificates()
	if len(list) != 1 || list[0].ID != certB {
		t.Errorf("listed after the removal: %+v", list)
	}
	if got := remove(t, d, certB); got != nil {
		t.Errorf("removed again: %v", got)
	}
}

// A certificate that a configuration the engine may run names stays,
// whatever the control plane says: the running one, last-known-good and
// one prepared after it. One only an older release names goes.
func TestRemoveCertificatesKeepsConfigured(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	selfSigned(t, d, certA, certB, certC, certD, certE)
	settle(d)

	rel1, dir1 := stage(t, d, 1, tlsConfig(1000, certE))
	commit(t, d, rel1, dir1)
	rel2, dir2 := stage(t, d, 2, tlsConfig(1000, certA))
	commit(t, d, rel2, dir2) // last-known-good
	rel3, dir3 := stage(t, d, 3, tlsConfig(1000, certB))
	run(t, d, rel3, dir3) // activated, not committed
	stage(t, d, 4, tlsConfig(1000, certC, certC))

	if got := remove(t, d); !slices.Equal(got, []string{certD, certE}) {
		t.Fatalf("removed %v, want %s and %s", got, certD, certE)
	}
	for _, id := range []string{certA, certB, certC} {
		if !exists(filepath.Join(certDir(d, id), "cert.pem")) {
			t.Errorf("%s, which a configuration names, was removed", id)
		}
	}
}

// What a rollout makes before it prepares the configuration that names it
// stays, even when another rollout's commit and cleanup come in between.
func TestRemoveCertificatesDuringRollout(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	rel1, dir1 := stage(t, d, 1, tlsConfig(1000, certA))
	selfSigned(t, d, certA)
	commit(t, d, rel1, dir1)

	// Rollout B makes X; rollout A commits revision 2, which doesn't name
	// it, and its cleanup doesn't keep it.
	selfSigned(t, d, certB)
	rel2, dir2 := stage(t, d, 2, tlsConfig(1000, certA))
	commit(t, d, rel2, dir2)
	if got := remove(t, d, certA); got != nil {
		t.Fatalf("removed %v during rollout B", got)
	}
	// Rollout B prepares revision 3, which names X: it stays from then on.
	stage(t, d, 3, tlsConfig(1000, certA, certB))
	advance(t, pendingCertificateGrace+time.Minute)
	if got := remove(t, d, certA); got != nil {
		t.Fatalf("removed %v after rollout B prepared", got)
	}
	if !exists(filepath.Join(certDir(d, certB), "key.pem")) {
		t.Fatal("rollout B's certificate is gone")
	}
}

// A certificate left by a rollout that was aborted stays for a while, and
// goes at a later cleanup.
func TestRemoveCertificatesAbortedRollout(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	selfSigned(t, d, certA)
	if got := remove(t, d); got != nil {
		t.Fatalf("removed %v right after it was made", got)
	}
	advance(t, pendingCertificateGrace-time.Minute)
	if got := remove(t, d); got != nil {
		t.Fatalf("removed %v within %v", got, pendingCertificateGrace)
	}
	advance(t, pendingCertificateGrace+time.Minute)
	if got := remove(t, d); !slices.Equal(got, []string{certA}) {
		t.Fatalf("removed %v after %v, want %s", got, pendingCertificateGrace, certA)
	}
}

// A commit that names a certificate takes over protecting it: once a later
// configuration no longer names it, a cleanup removes it at once.
func TestRemoveCertificatesAfterCommit(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	selfSigned(t, d, certA, certB)
	rel1, dir1 := stage(t, d, 1, tlsConfig(1000, certA))
	commit(t, d, rel1, dir1)
	d.certMu.Lock()
	_, pendA := d.pending[certA]
	_, pendB := d.pending[certB]
	d.certMu.Unlock()
	if pendA || !pendB {
		t.Fatalf("pending after the commit: %s %v, %s %v", certA, pendA, certB, pendB)
	}
	rel2, dir2 := stage(t, d, 2, tlsConfig(1000, certB))
	commit(t, d, rel2, dir2)
	if got := remove(t, d); !slices.Equal(got, []string{certA}) {
		t.Fatalf("removed %v, want %s", got, certA)
	}
}

// After an activation that failed and restored last-known-good, its files
// stay.
func TestRemoveCertificatesAfterFailedActivate(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	selfSigned(t, d, certA, certB)
	settle(d)
	rel1, dir1 := stage(t, d, 1, tlsConfig(1000, certA))
	commit(t, d, rel1, dir1)
	rel2, dir2 := stage(t, d, 2, tlsConfig(1000, certB))
	run(t, d, rel2, dir2)
	run(t, d, rel1, dir1) // restored last-known-good
	if got := remove(t, d); got != nil {
		t.Fatalf("removed %v", got)
	}
	// The next commit makes the failed release older than last-known-good.
	rel3, dir3 := stage(t, d, 3, tlsConfig(1000, certA))
	commit(t, d, rel3, dir3)
	if got := remove(t, d); !slices.Equal(got, []string{certB}) {
		t.Fatalf("removed %v after the next commit, want %s", got, certB)
	}
}

// Only directories named by a certificate ID are removed: other names, files
// and symbolic links stay, and a link is not followed.
func TestRemoveCertificatesLeavesOthers(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	root := filepath.Join(d.StateDir, "certificates")
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "key.pem"), []byte("x"), 0o600)
	for _, p := range []string{"not-a-uuid/key.pem", "0a000000-0000-4000-8000-00000000000a.tmp/key.pem"} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o700)
		os.WriteFile(filepath.Join(root, p), []byte("x"), 0o600)
	}
	if err := os.Symlink(outside, filepath.Join(root, certB)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, certC), []byte("x"), 0o600)
	// A link inside a removed certificate is removed, not what it names.
	selfSigned(t, d, certD)
	settle(d)
	os.Remove(filepath.Join(certDir(d, certD), "cert.pem"))
	if err := os.Symlink(filepath.Join(outside, "key.pem"), filepath.Join(certDir(d, certD), "cert.pem")); err != nil {
		t.Fatal(err)
	}

	if got := remove(t, d); !slices.Equal(got, []string{certD}) {
		t.Fatalf("removed %v, want only %s", got, certD)
	}
	for _, p := range []string{filepath.Join(root, "not-a-uuid", "key.pem"), filepath.Join(root, "0a000000-0000-4000-8000-00000000000a.tmp", "key.pem"),
		filepath.Join(root, certB), filepath.Join(root, certC), filepath.Join(outside, "key.pem")} {
		if !exists(p) {
			t.Errorf("%s was removed", p)
		}
	}
}

// When a configuration that may run can't be read, nothing is removed.
func TestRemoveCertificatesUnreadableConfig(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	selfSigned(t, d, certA)
	settle(d)
	_, dir := stage(t, d, 1, tlsConfig(1000, certA))
	os.WriteFile(filepath.Join(dir, "config.json"), []byte("{not json"), 0o600)
	if _, err := d.RemoveCertificates(nil); err == nil {
		t.Fatal("no error for a configuration it can't read")
	}
	if !exists(certDir(d, certA)) {
		t.Fatal("removed a certificate although it could not tell what is in use")
	}
}

func TestConfigCertificates(t *testing.T) {
	cfg := []byte(`{"inbounds":[
{"type":"trojan","tls":{"certificate_path":"certificates/0A000000-0000-4000-8000-00000000000A/cert.pem","key_path":"certificates/0a000000-0000-4000-8000-00000000000a/key.pem"}},
{"type":"hysteria2","tls":{"certificate_path":"./certificates/0b000000-0000-4000-8000-00000000000b/cert.pem"}},
{"type":"vless","tls":{"enabled":true,"reality":{"enabled":true}}},
{"type":"trojan","tls":{"certificate_path":"/etc/ssl/cert.pem","key_path":"certificates/../x/key.pem"}},
{"type":"shadowsocks"}]}`)
	got, err := configCertificates(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[certA] || !got[certB] {
		t.Errorf("got %v", got)
	}
	if _, err := configCertificates([]byte("[")); err == nil {
		t.Error("no error for invalid JSON")
	}
}

// A certificate whose key leaked is ordered again with a new key: once its
// chain is installed, the new key is in use and none waits.
func TestRevokedCertificateNewKey(t *testing.T) {
	d := &Driver{StateDir: t.TempDir()}
	ca := newTestCA(t)
	names := []string{"edge.example.com"}
	dir := certDir(d, certID)
	csr1, _, err := d.CertificateRequest(certID, "", names, false)
	if err != nil {
		t.Fatal(err)
	}
	chain1, _ := ca.signCSR(t, csr1)
	if _, err := d.InstallCertificate(certID, chain1, nil); err != nil {
		t.Fatal(err)
	}
	csr2, spki2, err := d.CertificateRequest(certID, "", names, true)
	if err != nil {
		t.Fatal(err)
	}
	chain2, serial2 := ca.signCSR(t, csr2)
	if _, err := d.InstallCertificate(certID, chain2, nil); err != nil || servedSerial(t, d, certID) != serial2 {
		t.Fatalf("new chain: %v", err)
	}
	k, err := readKey(filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(k.Public())
	if sha256.Sum256(pub) != spki2 {
		t.Error("key.pem is not the new key")
	}
	if exists(filepath.Join(dir, nextKeyFile)) {
		t.Error("a key still waits after its chain came")
	}

	// A shared certificate replaced while a key waits: the waiting key
	// is not for its chain and goes.
	if _, _, err := d.CertificateRequest(certID, "", names, true); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	chain3, _ := ca.sign(t, key.Public(), names)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := d.InstallCertificate(certID, chain3, keyPEM); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(dir, nextKeyFile)) {
		t.Error("a waiting key is left after a shared key replaced it")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "key.pem")); !bytes.Equal(b, keyPEM) {
		t.Error("key.pem is not the shared key")
	}
}

// With the engine: after an activation fails and last-known-good comes
// back, a cleanup that keeps nothing leaves last-known-good's files, and
// it keeps serving.
func TestDriverFailedActivateKeepsCertificates(t *testing.T) {
	d, v := testDriver(t)
	selfSigned(t, d, certA, certB)
	settle(d)
	p1, p2 := freePort(t), freePort(t)
	cfg1, cfg2 := tlsConfig(p1, certA), tlsConfig(p2, certB)
	deploy(t, d, release(1, v, cfg1), cfg1)
	rel2 := release(2, v, cfg2)
	if err := d.Prepare(context.Background(), rel2, cfg2); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p2))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := d.Activate(context.Background(), 2, rel2.ConfigDigest); code(err) != "engine_start_failed" {
		t.Fatalf("activate with the port taken: %v", err)
	}
	if got := remove(t, d); got != nil {
		t.Fatalf("removed %v", got)
	}
	if runningRevision(d) != 1 || !listening(p1) {
		t.Fatal("last-known-good stopped serving")
	}
	for _, id := range []string{certA, certB} {
		if !exists(filepath.Join(certDir(d, id), "key.pem")) {
			t.Errorf("%s was removed", id)
		}
	}
}
