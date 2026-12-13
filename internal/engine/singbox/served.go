// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
)

// CertificateListener is an inbound of the running configuration that
// serves a certificate from the state directory.
type CertificateListener struct {
	Tag     string
	Type    string
	Address string // host:port to reach it from this Host
	// ServerName is the name a handshake asks for: the inbound's
	// server_name, or else the certificate's first DNS name.
	ServerName string
	ALPN       []string
	QUIC       bool
}

// ServedMismatch is a listener that doesn't present the certificate it
// should: Serial is what it presented, Err why it couldn't be asked.
type ServedMismatch struct {
	Listener CertificateListener
	Serial   string
	Err      error
}

func (m ServedMismatch) String() string {
	if m.Err != nil {
		return fmt.Sprintf("%s (%s, %s): %v", m.Listener.Tag, m.Listener.Type, m.Listener.Address, m.Err)
	}
	return fmt.Sprintf("%s (%s, %s) presents serial %s", m.Listener.Tag, m.Listener.Type, m.Listener.Address, m.Serial)
}

// quicInbounds are the inbound types whose TLS runs over QUIC.
var quicInbounds = map[string]bool{"hysteria2": true, "hysteria": true, "tuic": true}

// servedTimeout bounds one handshake.
const servedTimeout = 3 * time.Second

// CertificateListeners returns the inbounds of the running configuration
// that serve certificate id from its directory.
func (d *Driver) CertificateListeners(id string) ([]CertificateListener, error) {
	if !validID(id) {
		return nil, fmt.Errorf("certificate ID %q is not a UUID", id)
	}
	b, err := os.ReadFile(filepath.Join(d.currentLink(), "config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Inbounds []struct {
			Type       string `json:"type"`
			Tag        string `json:"tag"`
			Listen     string `json:"listen"`
			ListenPort int    `json:"listen_port"`
			Obfs       *struct {
				Type string `json:"type"`
			} `json:"obfs"`
			TLS *struct {
				Enabled         bool     `json:"enabled"`
				ServerName      string   `json:"server_name"`
				CertificatePath string   `json:"certificate_path"`
				ALPN            []string `json:"alpn"`
			} `json:"tls"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("the running configuration: %w", err)
	}
	rel := filepath.Join("certificates", id, "cert.pem")
	abs := filepath.Join(d.StateDir, rel)
	var name string
	if c, err := os.ReadFile(abs); err == nil {
		if _, leaf, err := parseChain(c); err == nil && len(leaf.DNSNames) > 0 {
			name = leaf.DNSNames[0]
		}
	}
	var out []CertificateListener
	for _, in := range cfg.Inbounds {
		if in.TLS == nil || !in.TLS.Enabled || in.ListenPort == 0 {
			continue
		}
		p := filepath.Clean(in.TLS.CertificatePath)
		if p != rel && p != abs {
			continue
		}
		if in.Obfs != nil && in.Obfs.Type != "" {
			// An obfuscated QUIC listener answers only clients that know
			// its password; entries have none.
			continue
		}
		// A listener on every address (the engine's "::" takes IPv4 too)
		// is asked on the loopback address; one on an address, there.
		host := in.Listen
		if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
			host = "127.0.0.1"
		}
		l := CertificateListener{Tag: in.Tag, Type: in.Type, Address: net.JoinHostPort(host, strconv.Itoa(in.ListenPort)),
			ServerName: in.TLS.ServerName, ALPN: in.TLS.ALPN, QUIC: quicInbounds[in.Type]}
		if l.ServerName == "" {
			l.ServerName = name
		}
		out = append(out, l)
	}
	return out, nil
}

// CheckServed asks each listener of certificate id which certificate it
// presents, by a TLS handshake from this Host (a QUIC one for QUIC
// inbounds), and returns how many it asked and those that don't present
// serial (hex). Nothing is sent after the handshake. With no listener for
// the certificate, nothing is checked.
func (d *Driver) CheckServed(ctx context.Context, id, serial string) (int, []ServedMismatch, error) {
	want, ok := new(big.Int).SetString(serial, 16)
	if !ok {
		return 0, nil, fmt.Errorf("serial %q is not hex", serial)
	}
	ls, err := d.CertificateListeners(id)
	if err != nil {
		return 0, nil, err
	}
	var bad []ServedMismatch
	for _, l := range ls {
		leaf, err := presented(ctx, l)
		switch {
		case err != nil:
			bad = append(bad, ServedMismatch{Listener: l, Err: err})
		case leaf.SerialNumber.Cmp(want) != 0:
			bad = append(bad, ServedMismatch{Listener: l, Serial: hex.EncodeToString(leaf.SerialNumber.Bytes())})
		}
	}
	return len(ls), bad, nil
}

// presented returns the leaf certificate a listener presents. It checks
// nothing about it: only its serial is compared.
func presented(ctx context.Context, l CertificateListener) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, servedTimeout)
	defer cancel()
	tc := &tls.Config{ServerName: l.ServerName, NextProtos: l.ALPN, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	var st tls.ConnectionState
	if l.QUIC {
		if len(tc.NextProtos) == 0 {
			tc.NextProtos = []string{"h3"}
		}
		conn, err := quic.DialAddr(ctx, l.Address, tc, &quic.Config{HandshakeIdleTimeout: servedTimeout})
		if err != nil {
			return nil, err
		}
		st = conn.ConnectionState().TLS
		conn.CloseWithError(0, "")
	} else {
		dialer := &tls.Dialer{Config: tc}
		c, err := dialer.DialContext(ctx, "tcp", l.Address)
		if err != nil {
			return nil, err
		}
		st = c.(*tls.Conn).ConnectionState()
		c.Close()
	}
	if len(st.PeerCertificates) == 0 {
		return nil, errors.New("no certificate presented")
	}
	return st.PeerCertificates[0], nil
}
