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

// SOCKS5 probes an external SOCKS5 Node from source, when it is set, as the
// engine dials it: TCP reachability, authentication and the egress address
// the echo endpoint sees.
func SOCKS5(ctx context.Context, addr, user, pass, echoURL string, ca *x509.Certificate, source string) NodeResult {
	var r NodeResult
	d := dialerFrom(source)
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		r.TCPConnect = err
		r.Auth = errors.New("not reached")
		return r
	}
	c.Close()
	start := time.Now()
	ip, err := echoVia(ctx, addr, user, pass, echoURL, ca, source)
	r.Latency = time.Since(start)
	if err != nil {
		r.Auth = err
		r.FixedEgress = errors.New("not reached")
		return r
	}
	r.EgressAddress = ip
	again, err := echoVia(ctx, addr, user, pass, echoURL, ca, source)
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
	return echoVia(ctx, socksAddr, user, pass, echoURL, ca, "")
}

func echoVia(ctx context.Context, socksAddr, user, pass, echoURL string, ca *x509.Certificate, source string) (string, error) {
	var auth *proxy.Auth
	if user != "" {
		auth = &proxy.Auth{User: user, Password: pass}
	}
	dialer, err := proxy.SOCKS5("tcp", socksAddr, auth, dialerFrom(source))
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
	return fetchEcho(ctx, dialerFrom(source).DialContext, echoURL, ca)
}

// dialerFrom dials TCP from source when it is set.
func dialerFrom(source string) *net.Dialer {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if source != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
	}
	return d
}

// UDPRelay probes whether a SOCKS5 Node relays UDP from source, when it is
// set, as the engine uses it: a UDP association each for two datagrams to
// the UDP echo endpoint. The endpoint's name is resolved here, to IPv4, as
// routes resolve the names that UDP goes to before a Node. Value is the
// address the echo saw, or both when they differ. A failure is inconclusive
// when the echo doesn't answer this Host directly either.
func UDPRelay(ctx context.Context, addr, user, pass, echoAddr string, token []byte, source string) Reach {
	echo, err := net.ResolveUDPAddr("udp4", echoAddr)
	if err != nil {
		return Reach{Err: err, Inconclusive: true}
	}
	once := func() (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		a, _, err := associate(ctx, addr, user, pass, source)
		if err != nil {
			return "", err
		}
		defer a.Close()
		ip, _, err := a.echo(ctx, echo.String(), token)
		if err == nil && ip == "" {
			err = errors.New("no answer came back")
		}
		if err != nil {
			where := "its relay at " + a.relay.String()
			if a.relay.IP.IsPrivate() && !net.ParseIP(hostOf(a.control.RemoteAddr())).IsPrivate() {
				where += " (a private address, which the proxy should not hand to this Host)"
			}
			return "", fmt.Errorf("the proxy accepted UDP ASSOCIATE, but sending through %s failed: %s", where, Reason(err))
		}
		return ip, nil
	}
	ip, err := once()
	if err != nil {
		if d := UDPOutbound(ctx, echo.String(), token, source); d.Err != nil {
			return Reach{Err: fmt.Errorf("%s; the UDP echo doesn't answer this Host directly either: %w", Reason(err), d.Err), Inconclusive: true}
		}
		return Reach{Err: errors.New(Reason(err))}
	}
	if again, err := once(); err != nil {
		return Reach{Err: fmt.Errorf("second check failed: %s", Reason(err))}
	} else if again != ip {
		return Reach{Value: ip + ", " + again}
	}
	return Reach{Value: ip}
}

func hostOf(a net.Addr) string {
	h, _, _ := net.SplitHostPort(a.String())
	return h
}

// dialFunc is a proxy.ContextDialer made of a function.
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialFunc) Dial(network, addr string) (net.Conn, error) {
	return f(context.Background(), network, addr)
}

func (f dialFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}
