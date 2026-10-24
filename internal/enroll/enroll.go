// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package enroll registers this Host with the control plane using a one-time
// token and the pinned CA fingerprint from the install command.
package enroll

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/facts"
	"github.com/packet-boats/catboat-agent/internal/identity"
	"github.com/packet-boats/catboat-agent/internal/state"
)

type Options struct {
	Server        string // host:port of the control plane Agent listener
	ServerName    string // TLS name; defaults to the host part of Server
	Token         string
	CAFingerprint string
	StateDir      string
	SourceAddress string // optional local address to dial from
	AgentVersion  string
}

func Run(ctx context.Context, o Options) (*state.Enrollment, error) {
	ids := identity.Store{Dir: o.StateDir}
	if ids.Exists() {
		return nil, errors.New("this Host is already enrolled; remove the state directory to enroll again")
	}
	if o.ServerName == "" {
		host, _, err := net.SplitHostPort(o.Server)
		if err != nil {
			return nil, err
		}
		o.ServerName = host
	}
	if err := os.MkdirAll(o.StateDir, 0o700); err != nil {
		return nil, err
	}
	key, err := identity.NewKey()
	if err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	csr, err := identity.CSR(key, hostname)
	if err != nil {
		return nil, err
	}

	var ca *x509.Certificate
	tlsConf := identity.PinnedCAConfig(o.ServerName, o.CAFingerprint, func(c *x509.Certificate) { ca = c })
	cc, err := grpc.NewClient(o.Server,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConf)),
		grpc.WithContextDialer(Dialer(o.SourceAddress)))
	if err != nil {
		return nil, err
	}
	defer cc.Close()

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := agentv1.NewEnrollmentClient(cc).Enroll(ctx, &agentv1.EnrollRequest{
		Token:  o.Token,
		CsrDer: csr,
		Facts:  facts.Collect(o.AgentVersion, o.SourceAddress, ""),
	})
	if err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}
	if ca == nil {
		return nil, errors.New("enroll: CA was not verified")
	}
	if err := ids.Save(key, resp.CertificateDer, ca.Raw); err != nil {
		return nil, err
	}
	e := &state.Enrollment{
		Server:     o.Server,
		ServerName: o.ServerName,
		AgentID:    resp.AgentId,
		HostID:     resp.HostId,
		TenantID:   resp.TenantId,
		HostName:   resp.HostName,
	}
	d := &state.Dir{Path: o.StateDir}
	return e, d.SaveEnrollment(e)
}

// Dialer dials from a fixed local address when one is given. Hosts with
// several addresses use it to choose the one the control plane sees.
func Dialer(source string) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		d := net.Dialer{Timeout: 10 * time.Second}
		if source != "" {
			d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
		}
		return d.DialContext(ctx, "tcp", addr)
	}
}
