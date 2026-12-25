// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/auditlog"
	"github.com/packet-boats/catboat-agent/internal/clock"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
	"github.com/packet-boats/catboat-agent/internal/latency"
	"github.com/packet-boats/catboat-agent/internal/state"
	"github.com/packet-boats/catboat-agent/internal/usage"
)

func TestUnsupportedNamesTheField(t *testing.T) {
	known := &agentv1.ControllerEnvelope{Body: &agentv1.ControllerEnvelope_EngineSwitch{EngineSwitch: &agentv1.EngineSwitch{}}}
	if got := unsupported(known).GetUnsupported().GetFieldNumber(); got != 17 {
		t.Errorf("a defined message the Agent does not handle: field %d, want 17", got)
	}

	// A body from a newer protocol arrives as an unknown field.
	b, err := proto.Marshal(&agentv1.ControllerEnvelope{OperationId: "op"})
	if err != nil {
		t.Fatal(err)
	}
	b = protowire.AppendTag(b, 99, protowire.BytesType)
	b = protowire.AppendBytes(b, nil)
	var newer agentv1.ControllerEnvelope
	if err := proto.Unmarshal(b, &newer); err != nil {
		t.Fatal(err)
	}
	if got := unsupported(&newer).GetUnsupported().GetFieldNumber(); got != 99 {
		t.Errorf("a message from a newer protocol: field %d, want 99", got)
	}
}

func TestCheckTerm(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.DiscardHandler)
	a := &Agent{Log: log, dir: &state.Dir{Path: dir}, enr: &state.Enrollment{HostID: "h1"},
		audit: &auditlog.Log{Dir: dir, Log: log}, ctl: &state.Controller{}}
	env := func(gen, term uint64) *agentv1.ControllerEnvelope {
		return &agentv1.ControllerEnvelope{OperationId: "op", Generation: gen, ControllerTerm: term}
	}
	for _, c := range []struct {
		gen, term uint64
		ok        bool
	}{
		{0, 0, true},  // a control plane that sends no term
		{0, 3, true},  // a new leader
		{0, 3, true},  // the same leader
		{0, 2, false}, // the leader before it
		{0, 4, true},
		{1, 1, true},  // restored from a backup, generation raised
		{0, 9, false}, // an older generation loses whatever its term
		{1, 0, false},
	} {
		err := a.checkTerm(env(c.gen, c.term))
		if (err == nil) != c.ok {
			t.Errorf("generation %d term %d: err %v, want accepted %v", c.gen, c.term, err, c.ok)
		}
	}
	count := map[string]int{}
	for _, e := range a.audit.Pending(10) {
		count[e.Action]++
	}
	if count["controller.stale_term"] != 3 || count["controller.generation_raised"] != 1 {
		t.Errorf("audit events %v, want 3 controller.stale_term and 1 controller.generation_raised", count)
	}

	// A restarted Agent still refuses the old leader.
	saved, err := a.dir.LoadController()
	if err != nil {
		t.Fatal(err)
	}
	if saved.Generation != 1 || saved.Term != 1 {
		t.Fatalf("saved generation %d term %d, want 1 and 1", saved.Generation, saved.Term)
	}
	b := &Agent{Log: log, dir: a.dir, enr: a.enr, audit: a.audit, ctl: saved}
	if b.checkTerm(env(0, 4)) == nil {
		t.Error("a restarted Agent accepted a command from before the restore")
	}
}

func TestEndpoints(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.DiscardHandler)
	a := &Agent{Log: log, dir: &state.Dir{Path: dir}, enr: &state.Enrollment{HostID: "h1", Server: "cp.example:7443"},
		audit: &auditlog.Log{Dir: dir, Log: log}, ctl: &state.Controller{}}
	if got := a.servers(); !slices.Equal(got, []string{"cp.example:7443"}) {
		t.Errorf("without a list: %v", got)
	}
	a.setEndpoints(&agentv1.ControlPlaneEndpoints{Addresses: []string{"10.0.0.1:7443", "no-port", "10.0.0.2:7443", "10.0.0.1:7443"}})
	want := []string{"10.0.0.1:7443", "10.0.0.2:7443", "cp.example:7443"}
	if got := a.servers(); !slices.Equal(got, want) {
		t.Errorf("servers %v, want %v", got, want)
	}
	// The enrolled address is not tried twice.
	a.setEndpoints(&agentv1.ControlPlaneEndpoints{Addresses: []string{"cp.example:7443", "10.0.0.2:7443"}})
	if got := a.servers(); !slices.Equal(got, []string{"cp.example:7443", "10.0.0.2:7443"}) {
		t.Errorf("servers %v", got)
	}
	// A new term keeps the list, and both survive a restart.
	if err := a.checkTerm(&agentv1.ControllerEnvelope{ControllerTerm: 2}); err != nil {
		t.Fatal(err)
	}
	saved, err := a.dir.LoadController()
	if err != nil {
		t.Fatal(err)
	}
	if saved.Term != 2 || !slices.Equal(saved.Endpoints, []string{"cp.example:7443", "10.0.0.2:7443"}) {
		t.Errorf("saved %+v", saved)
	}
	// An empty list goes back to the enrolled address.
	a.setEndpoints(&agentv1.ControlPlaneEndpoints{})
	if got := a.servers(); !slices.Equal(got, []string{"cp.example:7443"}) {
		t.Errorf("after an empty list: %v", got)
	}
}

func TestInboundUsers(t *testing.T) {
	in := &agentv1.ManagedInbound{InboundTag: "vless-r1", Users: []*agentv1.ManagedUser{
		{Name: "a", UserPsk: "cHNr", InboundCredentials: map[string]string{"vless-r1": "uuid-a:xtls-rprx-vision", "hy2-r1": "pw-a"}},
		{Name: "b", UserPsk: "cHNr"},
		{Name: "c", UserPsk: "cHNr", InboundCredentials: map[string]string{"vless-r1": ""}},
	}}
	got := inboundUsers(in)
	want := map[string]string{"a": "uuid-a:xtls-rprx-vision", "b": "cHNr", "c": "cHNr"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for name, cred := range want {
		if got[name] != cred {
			t.Errorf("user %s: got %q, want %q", name, got[name], cred)
		}
	}

	// A device's previous key is a user of its own on an ingress inbound,
	// with its own credential there.
	prev := &agentv1.PreviousKey{UserPsk: "b2xk", InboundCredentials: map[string]string{"vless-r1": "uuid-old:xtls-rprx-vision"},
		Until: timestamppb.Now()}
	in.Users[0].Previous = prev
	if got := inboundUsers(in); len(got) != 3 {
		t.Fatalf("not an ingress: %v", got)
	}
	in.Ingress = true
	got = inboundUsers(in)
	if pn := usage.PreviousName("a", prev); len(got) != 4 || got[pn] != "uuid-old:xtls-rprx-vision" || got["a"] != "uuid-a:xtls-rprx-vision" {
		t.Fatalf("with a previous key: %v", got)
	}
}

// On a shared listener a device is a user per route it may use there,
// with that route's credential; previous keys follow, except on a
// single-key listener.
func TestInboundUsersOnListener(t *testing.T) {
	lu := func(tag, route, cred string) *agentv1.ListenerUser {
		return &agentv1.ListenerUser{ListenerTag: tag, RouteInstanceId: route, Credential: cred}
	}
	prev := &agentv1.PreviousKey{UserPsk: "b2xk", Until: timestamppb.Now(),
		ListenerUsers: []*agentv1.ListenerUser{lu("listener-1", "r1", "old-1")}}
	in := &agentv1.ManagedInbound{InboundTag: "listener-1", Ingress: true,
		ListenerRoutes: map[string]string{"r1": "ingress-r1", "r2": "ingress-r2"}, Users: []*agentv1.ManagedUser{
			{Name: "a", UserPsk: "cHNr", InboundCredentials: map[string]string{"listener-1": "not-this"}, Previous: prev,
				ListenerUsers: []*agentv1.ListenerUser{lu("listener-1", "r1", "uuid-1"), lu("listener-1", "r2", "uuid-2"), lu("listener-9", "r9", "x")}},
			{Name: "b", UserPsk: "cHNr"},
		}}
	pn := usage.PreviousListenerName("a", prev.ListenerUsers[0])
	want := map[string]string{"a@r1": "uuid-1", "a@r2": "uuid-2", pn: "old-1"}
	if got := inboundUsers(in); !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	in.SingleKey = true
	delete(want, pn)
	if got := inboundUsers(in); !maps.Equal(got, want) {
		t.Fatalf("single-key: got %v, want %v", got, want)
	}

	// A previous key with listener credentials alone gives the other
	// inbounds no user.
	prev.UserPsk = ""
	own := &agentv1.ManagedInbound{InboundTag: "in-2", Ingress: true, Users: []*agentv1.ManagedUser{{Name: "a", UserPsk: "cHNr", Previous: prev}}}
	if got := inboundUsers(own); !maps.Equal(got, map[string]string{"a": "cHNr"}) {
		t.Fatalf("another inbound: got %v", got)
	}
}

func TestGenerateCertificateKey(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.DiscardHandler)
	a := &Agent{Log: log, dir: &state.Dir{Path: dir}, driver: &singbox.Driver{StateDir: dir, Log: log}}
	gen := func(m *agentv1.GenerateCertificateKey) *agentv1.AgentEnvelope {
		return a.dispatch(context.Background(), &agentv1.ControllerEnvelope{OperationId: "op",
			Body: &agentv1.ControllerEnvelope_GenerateCertificateKey{GenerateCertificateKey: m}})
	}
	id := "6f0c1a9e-3b2d-4c5e-8f70-112233445566"
	r := gen(&agentv1.GenerateCertificateKey{CertificateId: id, SelfSigned: true}).GetCertificateKey()
	if r.GetResult() != agentv1.Result_RESULT_OK || r.CertificateId != id || len(r.SpkiSha256) != 32 || len(r.CsrDer) != 0 {
		t.Fatalf("self-signed: %+v", r)
	}
	cert, err := x509.ParseCertificate(r.CertificateDer)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo); !bytes.Equal(sum[:], r.SpkiSha256) {
		t.Error("spki_sha256 is not the certificate's")
	}

	r = gen(&agentv1.GenerateCertificateKey{CertificateId: "../x", SelfSigned: true}).GetCertificateKey()
	if r.GetResult() != agentv1.Result_RESULT_FAILED || r.ErrorDetail == "" || len(r.SpkiSha256) != 0 {
		t.Errorf("a bad ID: %+v", r)
	}

	// A certificate a CA signs: the Agent answers with a CSR, and installs
	// the chain the control plane sends back.
	const caID = "7a1b2c3d-4e5f-4061-8273-8495a6b7c8d9"
	r = gen(&agentv1.GenerateCertificateKey{CertificateId: caID, DnsNames: []string{"edge.example.com"}}).GetCertificateKey()
	if r.GetResult() != agentv1.Result_RESULT_OK || len(r.CsrDer) == 0 || len(r.SpkiSha256) != 32 || len(r.CertificateDer) != 0 {
		t.Fatalf("CSR: %+v", r)
	}
	csr, err := x509.ParseCertificateRequest(r.CsrDer)
	if err != nil || csr.CheckSignature() != nil || !slices.Equal(csr.DNSNames, []string{"edge.example.com"}) {
		t.Fatalf("CSR %v: %v", csr, err)
	}
	if sum := sha256.Sum256(csr.RawSubjectPublicKeyInfo); !bytes.Equal(sum[:], r.SpkiSha256) {
		t.Error("spki_sha256 is not the CSR's")
	}
	chain, serial := signCSR(t, csr)
	install := func(m *agentv1.InstallCertificate) []*agentv1.ServedCertificate {
		return a.dispatch(context.Background(), &agentv1.ControllerEnvelope{OperationId: "op2",
			Body: &agentv1.ControllerEnvelope_InstallCertificate{InstallCertificate: m}}).GetServedCertificates().GetItems()
	}
	served := install(&agentv1.InstallCertificate{CertificateId: caID, ChainPem: chain, Serial: strings.ToUpper("00" + serial)})
	if len(served) != 2 || served[0].CertificateId != id || served[1].CertificateId != caID || served[1].Serial != serial || served[1].ErrorDetail != "" {
		t.Fatalf("served after the install: %v", served)
	}
	// A serial that isn't the chain's is refused, and the item says why.
	served = install(&agentv1.InstallCertificate{CertificateId: caID, ChainPem: chain, Serial: "ff"})
	if served[1].Serial != serial || !strings.Contains(served[1].ErrorDetail, "not ff") {
		t.Fatalf("wrong serial: %v", served)
	}
	// So is a chain for a key that isn't the Host's, on a certificate the
	// Host has no files for.
	const other = "8a1b2c3d-4e5f-4061-8273-8495a6b7c8d9"
	served = install(&agentv1.InstallCertificate{CertificateId: other, ChainPem: chain})
	if len(served) != 3 || served[2].CertificateId != other || served[2].Serial != "" || served[2].ErrorDetail == "" {
		t.Fatalf("foreign chain: %v", served)
	}
}

// signCSR signs a CSR with a throwaway CA and returns the chain, leaf
// first, and the leaf's serial in hex.
func signCSR(t *testing.T, csr *x509.CertificateRequest) ([]byte, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(caDER)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(0x1234abcd), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(90 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...), "1234abcd"
}

// The control plane tells the Agent where to answer latency checks, then
// asks it to measure; the results carry what the responder says of itself.
func TestLatency(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint32(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	a := &Agent{Log: slog.New(slog.DiscardHandler), SourceAddress: "127.0.0.1"}
	a.latency = &latency.Responder{Log: a.Log, Source: a.SourceAddress}
	defer a.latency.Close()
	ctx := context.Background()
	if reply := a.dispatch(ctx, &agentv1.ControllerEnvelope{OperationId: "op1", Body: &agentv1.ControllerEnvelope_LatencyResponder{
		LatencyResponder: &agentv1.LatencyResponder{Port: port, Allow: []string{"127.0.0.1"}, Token: []byte("tok")}}}); reply != nil {
		t.Fatalf("the responder's settings get no reply: %v", reply)
	}
	target := &agentv1.LatencyTarget{TargetId: "h2", Kind: "host", Address: net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), Token: []byte("tok"), TcpSamples: 3, UdpSamples: 5}
	gone := &agentv1.LatencyTarget{TargetId: "h3", Kind: "host", Address: "127.0.0.1:1", TcpSamples: 2}
	reply := a.dispatch(ctx, &agentv1.ControllerEnvelope{OperationId: "op2", Body: &agentv1.ControllerEnvelope_Probes{
		Probes: &agentv1.ProbeConfig{Latency: &agentv1.LatencyProbe{Targets: []*agentv1.LatencyTarget{target, gone}}}}})
	p := reply.GetProbes()
	if len(p.GetLatency()) != 2 {
		t.Fatalf("results: %v", p)
	}
	ok, refused := p.Latency[0], p.Latency[1]
	if ok.TargetId != "h2" || ok.Result != agentv1.Result_RESULT_OK || ok.TcpOk != 3 || ok.UdpReceived != 5 || ok.RttP50Us <= 0 || ok.Family != "ipv4" {
		t.Errorf("a Host that answers: %v", ok)
	}
	if refused.TargetId != "h3" || refused.Result != agentv1.Result_RESULT_FAILED || refused.ErrorDetail == "" || refused.TcpOk != 0 {
		t.Errorf("nothing listening: %v", refused)
	}
	if r := p.GetLatencyResponder(); r.GetPort() != port || !r.GetListening() || r.GetErrorDetail() != "" {
		t.Errorf("responder: %v", r)
	}
}

// RemoveCertificates deletes what the Host no longer needs, records each
// removal in the local audit, and answers with what the Host still has.
func TestRemoveCertificates(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.DiscardHandler)
	a := &Agent{Log: log, dir: &state.Dir{Path: dir}, driver: &singbox.Driver{StateDir: dir, Log: log},
		audit: &auditlog.Log{Dir: dir, Log: log}}
	if !slices.Contains(Capabilities(), "remove_certificates") {
		t.Fatal("the heartbeat does not offer remove_certificates")
	}
	ids := []string{"6f0c1a9e-3b2d-4c5e-8f70-112233445566", "7a1b2c3d-4e5f-4061-8273-8495a6b7c8d9", "8a1b2c3d-4e5f-4061-8273-8495a6b7c8d9"}
	for _, id := range ids[:2] {
		r := a.dispatch(context.Background(), &agentv1.ControllerEnvelope{OperationId: "op",
			Body: &agentv1.ControllerEnvelope_GenerateCertificateKey{GenerateCertificateKey: &agentv1.GenerateCertificateKey{
				CertificateId: id, SelfSigned: true}}}).GetCertificateKey()
		if r.GetResult() != agentv1.Result_RESULT_OK {
			t.Fatal(r)
		}
	}
	r := a.dispatch(context.Background(), &agentv1.ControllerEnvelope{OperationId: "op",
		Body: &agentv1.ControllerEnvelope_GenerateCertificateKey{GenerateCertificateKey: &agentv1.GenerateCertificateKey{
			CertificateId: ids[2], DnsNames: []string{"edge.example.com"}}}}).GetCertificateKey()
	if r.GetResult() != agentv1.Result_RESULT_OK {
		t.Fatal(r)
	}
	remove := func(keep ...string) []*agentv1.ServedCertificate {
		env := a.dispatch(context.Background(), &agentv1.ControllerEnvelope{OperationId: "op-rm",
			Body: &agentv1.ControllerEnvelope_RemoveCertificates{RemoveCertificates: &agentv1.RemoveCertificates{KeepCertificateIds: keep}}})
		if env.GetServedCertificates() == nil {
			t.Fatalf("answer: %v", env)
		}
		return env.GetServedCertificates().GetItems()
	}

	// Just made: a rollout may be about to prepare a configuration that
	// names them.
	if got := remove(); len(got) != 2 || len(a.audit.Pending(10)) != 0 {
		t.Fatalf("removed what was just made: %v", got)
	}
	offset := filepath.Join(t.TempDir(), "offset")
	os.WriteFile(offset, []byte("11m"), 0o600)
	clock.UseOffsetFile(offset)
	t.Cleanup(func() { clock.UseOffsetFile("") })
	got := remove(ids[0])
	if len(got) != 1 || got[0].CertificateId != ids[0] || got[0].Serial == "" {
		t.Fatalf("answer after the removal: %v", got)
	}
	for _, id := range ids[1:] {
		if _, err := os.Stat(filepath.Join(dir, "certificates", id)); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", id, err)
		}
	}
	evs := a.audit.Pending(10)
	if len(evs) != 2 {
		t.Fatalf("audit events: %+v", evs)
	}
	for i, ev := range evs {
		if ev.Action != "certificate.remove" || ev.ResourceType != "certificate" || ev.ResourceID != ids[i+1] || ev.Outcome != "succeeded" ||
			ev.Payload["operation_id"] != "op-rm" {
			t.Errorf("event %d: %+v", i, ev)
		}
	}
	if evs[0].Payload["had_chain"] != true || evs[0].Payload["serial"] == "" || evs[0].Payload["not_after"] == nil {
		t.Errorf("a certificate with a chain: %v", evs[0].Payload)
	}
	if evs[1].Payload["had_chain"] != false || evs[1].Payload["serial"] != "" || evs[1].Payload["not_after"] != nil {
		t.Errorf("a key without its chain: %v", evs[1].Payload)
	}

	// One that can't be removed is recorded as a failure.
	if os.Geteuid() == 0 {
		return // root removes it anyway
	}
	stuck := filepath.Join(dir, "certificates", ids[0])
	os.Chmod(stuck, 0o500)
	t.Cleanup(func() { os.Chmod(stuck, 0o700) })
	if got := remove(); len(got) != 1 {
		t.Fatalf("answer after a failed removal: %v", got)
	}
	evs = a.audit.Pending(10)
	if len(evs) != 3 || evs[2].ResourceID != ids[0] || evs[2].Outcome != "failed" || evs[2].Reason == "" {
		t.Fatalf("failed removal: %+v", evs[len(evs)-1])
	}
}

// httpProxy is an HTTP proxy that wants Basic authentication and tunnels
// CONNECTs.
func httpProxy(t *testing.T, user, pass string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Header.Get("Proxy-Authorization") != want {
					io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go io.Copy(up, br)
				io.Copy(c, up)
			}()
		}
	}()
	return l.Addr().String()
}

func TestHTTPNodeProbe(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		io.WriteString(w, `{"ip":"`+host+`"}`)
	}))
	defer echo.Close()
	const pass = "proxy-password-that-must-not-show"
	addr := httpProxy(t, "exit", pass)
	var logs bytes.Buffer
	a := &Agent{Log: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	if !slices.Contains(Capabilities(), "http_nodes") {
		t.Fatal("the Agent doesn't say it handles HTTP proxy Nodes")
	}
	probeNode := func(id, password, kind string) map[string]*agentv1.ProbeResult {
		reply := a.dispatch(context.Background(), &agentv1.ControllerEnvelope{OperationId: id, Body: &agentv1.ControllerEnvelope_Probes{
			Probes: &agentv1.ProbeConfig{Nodes: []*agentv1.NodeProbe{{NodeId: id, Kind: kind, Address: addr, Username: "exit", Password: password, EchoUrl: echo.URL + "/v1/echo"}}}}})
		out := map[string]*agentv1.ProbeResult{}
		for _, r := range reply.GetProbes().GetResults() {
			if r.TargetId != id {
				t.Errorf("result for %s: %v", r.TargetId, r)
			}
			out[r.Property] = r
			if strings.Contains(r.ErrorDetail, pass) || strings.Contains(r.Value, pass) {
				t.Errorf("%s holds the password: %v", r.Property, r)
			}
		}
		return out
	}
	ok := agentv1.Result_RESULT_OK
	got := probeNode("n1", pass, "http")
	if got["tcp_connect"].GetResult() != ok || got["auth"].GetResult() != ok || got["egress_address"].GetValue() != "127.0.0.1" ||
		got["fixed_egress"].GetResult() != ok || got["udp_relay"].GetResult() != agentv1.Result_RESULT_FAILED ||
		got["udp_relay"].GetErrorDetail() != "an HTTP proxy carries TCP only" || got["ipv6_egress"] != nil {
		t.Errorf("right password: %v", got)
	}
	got = probeNode("n2", "wrong", "http")
	if got["tcp_connect"].GetResult() != ok || got["auth"].GetResult() != agentv1.Result_RESULT_FAILED ||
		got["auth"].GetErrorDetail() != "the proxy rejected the username or password (407 Proxy Authentication Required)" || got["egress_address"] != nil {
		t.Errorf("wrong password: %v", got)
	}
	if got := probeNode("n3", pass, "shadowsocks"); got["tcp_connect"].GetErrorDetail() != "probe kind not supported: shadowsocks" {
		t.Errorf("unknown kind: %v", got)
	}
	if strings.Contains(logs.String(), pass) || !strings.Contains(logs.String(), "probed an external Node") {
		t.Errorf("logs:\n%s", logs.String())
	}
}

// socksProxy is a SOCKS5 proxy for exit and pass that carries TCP, and UDP
// when udp is set.
func socksProxy(t *testing.T, pass string, udp bool) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	serve := func(c net.Conn) {
		defer c.Close()
		b := make([]byte, 512)
		c.Read(b)
		c.Write([]byte{5, 2})
		n, _ := c.Read(b)
		if string(b[:n]) != "\x01\x04exit"+string(rune(len(pass)))+pass {
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
		if n, _ = c.Read(b); n < 10 {
			return
		}
		switch {
		case b[1] == 1:
			up, err := net.Dial("tcp", net.JoinHostPort(net.IP(b[4:8]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[8:])))))
			if err != nil {
				return
			}
			defer up.Close()
			c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			go io.Copy(up, c)
			io.Copy(c, up)
		case b[1] == 3 && udp:
			in, _ := net.ListenPacket("udp4", "127.0.0.1:0")
			defer in.Close()
			c.Write(binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 0, 0, 0, 0}, uint16(in.LocalAddr().(*net.UDPAddr).Port)))
			go func() {
				q := make([]byte, 1500)
				var client net.Addr
				for {
					n, from, err := in.ReadFrom(q[10:])
					if err != nil {
						return
					}
					if client == nil || from.String() == client.String() {
						client = from
						in.WriteTo(q[20:10+n], &net.UDPAddr{IP: net.IP(q[14:18]).To4(), Port: int(binary.BigEndian.Uint16(q[18:20]))})
						continue
					}
					copy(q, []byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 0})
					in.WriteTo(q[:10+n], client)
				}
			}()
			io.Copy(io.Discard, c)
		default:
			c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return l.Addr().String()
}

// TestSOCKSNodeUDPProbe checks udp_relay for SOCKS5 Nodes: probed only when
// the control plane names its UDP echo, and only when the Node relays TCP.
func TestSOCKSNodeUDPProbe(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		io.WriteString(w, `{"ip":"`+host+`"}`)
	}))
	defer echo.Close()
	token := []byte("0123456789abcdef")
	uc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	go func() {
		b := make([]byte, 1500)
		for {
			_, from, err := uc.ReadFrom(b)
			if err != nil {
				return
			}
			uc.WriteTo([]byte("CBU1"+string(token)+from.String()), from)
		}
	}()
	if !slices.Contains(Capabilities(), "node_udp") {
		t.Fatal("the Agent doesn't say it probes UDP through SOCKS5 Nodes")
	}
	const pass = "node-password"
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	probeNode := func(addr, password, udpEcho string) map[string]*agentv1.ProbeResult {
		reply := a.dispatch(context.Background(), &agentv1.ControllerEnvelope{OperationId: "p", Body: &agentv1.ControllerEnvelope_Probes{
			Probes: &agentv1.ProbeConfig{Nodes: []*agentv1.NodeProbe{{NodeId: "n", Kind: "socks", Address: addr, Username: "exit", Password: password,
				EchoUrl: echo.URL + "/v1/echo", UdpEchoAddress: udpEcho, UdpToken: token}}}}})
		out := map[string]*agentv1.ProbeResult{}
		for _, r := range reply.GetProbes().GetResults() {
			out[r.Property] = r
		}
		return out
	}
	ok, failed := agentv1.Result_RESULT_OK, agentv1.Result_RESULT_FAILED
	relays, tcpOnly := socksProxy(t, pass, true), socksProxy(t, pass, false)
	got := probeNode(relays, pass, uc.LocalAddr().String())
	if got["egress_address"].GetValue() != "127.0.0.1" || got["udp_relay"].GetResult() != ok || got["udp_relay"].GetValue() != "127.0.0.1" {
		t.Errorf("a proxy that relays UDP: %v", got)
	}
	got = probeNode(tcpOnly, pass, uc.LocalAddr().String())
	if got["auth"].GetResult() != ok || got["udp_relay"].GetResult() != failed ||
		got["udp_relay"].GetErrorDetail() != "UDP ASSOCIATE refused: command not supported (reply 7)" {
		t.Errorf("a proxy for TCP only: %v", got)
	}
	if got = probeNode(relays, pass, ""); got["auth"].GetResult() != ok || got["udp_relay"] != nil {
		t.Errorf("no UDP echo named: %v", got)
	}
	if got = probeNode(relays, "wrong", uc.LocalAddr().String()); got["auth"].GetResult() != failed || got["udp_relay"] != nil {
		t.Errorf("wrong password: %v", got)
	}
}

func TestPortProbeArguments(t *testing.T) {
	a := &Agent{}
	for _, p := range []*agentv1.PortProbe{{PortId: "l1", Proto: "sctp", Port: 443}, {PortId: "l1", Proto: "tcp"}} {
		if r := a.portProbe(p); r.Result != agentv1.Result_RESULT_FAILED || r.TargetId != "l1" || r.Property != "port_free" {
			t.Fatalf("%v: %+v", p, r)
		}
	}
}
