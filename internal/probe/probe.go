// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package probe runs capability and path checks from this Host. Probes run
// on the Host that will dial the resource, because allow lists, NAT and the
// egress address depend on where the connection starts.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/net/proxy"
)

// Echo is the control plane's echo endpoint answer.
type Echo struct {
	IP string `json:"ip"`
}

// NodeResult is the outcome of one probe of an external Node.
type NodeResult struct {
	TCPConnect    error // the proxy port accepts TCP and, for an HTTP proxy, CONNECT
	Auth          error // the proxy accepts the credentials and relays
	EgressAddress string
	// FixedEgress is nil when a second check saw the same egress address. A
	// proxy that rotates its exit cannot carry a fixed-egress route.
	FixedEgress error
	Latency     time.Duration
}

// SOCKS5 probes an external SOCKS5 Node: TCP reachability, authentication and
// the egress address the echo endpoint sees.
func SOCKS5(ctx context.Context, addr, user, pass, echoURL string, ca *x509.Certificate) NodeResult {
	var r NodeResult
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		r.TCPConnect = err
		r.Auth = errors.New("not reached")
		return r
	}
	c.Close()
	start := time.Now()
	ip, err := EchoVia(ctx, addr, user, pass, echoURL, ca)
	r.Latency = time.Since(start)
	if err != nil {
		r.Auth = err
		r.FixedEgress = errors.New("not reached")
		return r
	}
	r.EgressAddress = ip
	again, err := EchoVia(ctx, addr, user, pass, echoURL, ca)
	switch {
	case err != nil:
		r.FixedEgress = fmt.Errorf("second check failed: %w", err)
	case again != ip:
		r.FixedEgress = fmt.Errorf("egress address changed between checks: %s, then %s", ip, again)
	}
	return r
}

// EchoVia fetches the echo endpoint through a SOCKS5 proxy and returns the IP
// address the control plane saw. The host name is passed to the proxy
// unresolved, so the last hop resolves it.
func EchoVia(ctx context.Context, socksAddr, user, pass, echoURL string, ca *x509.Certificate) (string, error) {
	var auth *proxy.Auth
	if user != "" {
		auth = &proxy.Auth{User: user, Password: pass}
	}
	dialer, err := proxy.SOCKS5("tcp", socksAddr, auth, &net.Dialer{Timeout: 5 * time.Second})
	if err != nil {
		return "", err
	}
	return fetchEcho(ctx, dialer.(proxy.ContextDialer).DialContext, echoURL, ca)
}

// fetchEcho fetches the echo endpoint over connections from dial and returns
// the IP address the control plane saw.
func fetchEcho(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), echoURL string, ca *x509.Certificate) (string, error) {
	u, err := url.Parse(echoURL)
	if err != nil {
		return "", err
	}
	pool := x509.NewCertPool()
	if ca != nil {
		pool.AddCert(ca)
	}
	tr := &http.Transport{
		DialContext:       dial,
		TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: u.Hostname(), MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, echoURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("echo endpoint returned %d", resp.StatusCode)
	}
	var e Echo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e); err != nil {
		return "", err
	}
	if net.ParseIP(e.IP) == nil {
		return "", errors.New("echo endpoint returned no address")
	}
	return e.IP, nil
}

// EchoPath is EchoVia for a route's health check: it also returns the bytes
// sent and received through the proxy.
func EchoPath(ctx context.Context, socksAddr, user, pass, echoURL string, ca *x509.Certificate) (string, uint64, error) {
	var auth *proxy.Auth
	if user != "" {
		auth = &proxy.Auth{User: user, Password: pass}
	}
	var conns []*CountingConn
	fwd := dialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := net.Dialer{Timeout: 5 * time.Second}
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		cc := &CountingConn{Conn: c}
		conns = append(conns, cc)
		return cc, nil
	})
	dialer, err := proxy.SOCKS5("tcp", socksAddr, auth, fwd)
	if err != nil {
		return "", 0, err
	}
	ip, err := fetchEcho(ctx, dialer.(proxy.ContextDialer).DialContext, echoURL, ca)
	var moved uint64
	for _, c := range conns {
		moved += c.Bytes()
	}
	return ip, moved, err
}

// EchoDirect fetches the echo endpoint from this Host itself, from source
// when it is set: whether the control plane's echo answers at all.
func EchoDirect(ctx context.Context, echoURL string, ca *x509.Certificate, source string) (string, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	if source != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
	}
	return fetchEcho(ctx, d.DialContext, echoURL, ca)
}

// dialFunc is a proxy.ContextDialer made of a function.
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialFunc) Dial(network, addr string) (net.Conn, error) {
	return f(context.Background(), network, addr)
}

func (f dialFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}
