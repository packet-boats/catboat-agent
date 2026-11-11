// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/auditlog"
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
	// Keys for a CSR come with ACME certificates, which this Agent does not do yet.
	if u := gen(&agentv1.GenerateCertificateKey{CertificateId: id}).GetUnsupported(); u.GetFieldNumber() != 24 {
		t.Errorf("a CSR request: %v, want unsupported field 24", u)
	}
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
