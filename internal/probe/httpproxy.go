// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// ConnectWait bounds how long a Node probe waits for an HTTP proxy's
// answer to CONNECT.
var ConnectWait = 10 * time.Second

// Codes of the ways an HTTP proxy fails CONNECT, as hop checks report
// them; a dial fails as timeout, refused or unreachable.
const (
	CodeHTTPProxy   = "http_proxy"   // no HTTP/1.x answer
	CodeHTTPAuth    = "http_auth"    // 407: the credentials were refused, or none were sent
	CodeHTTPRefused = "http_refused" // another status than 2xx
)

// HTTPProxy probes an external HTTP proxy Node from source, when it is set,
// as the engine dials it: TCP to the proxy, CONNECT to the echo endpoint
// with the credentials, and the egress address the echo endpoint sees
// through the tunnel, twice. TCPConnect fails when the proxy doesn't carry
// the connection (no TCP, no HTTP answer, CONNECT refused), Auth when it
// refuses the credentials (407) or the echo endpoint doesn't answer
// through it. The errors are readable and never hold the password.
func HTTPProxy(ctx context.Context, addr, user, pass, echoURL string, ca *x509.Certificate, source string) NodeResult {
	var r NodeResult
	start := time.Now()
	ip, err := EchoViaHTTP(ctx, addr, user, pass, echoURL, ca, source)
	r.Latency = time.Since(start)
	if err != nil {
		var f *Failure
		switch {
		case !errors.As(err, &f):
			// The tunnel was open: the echo endpoint didn't answer
			// through it.
			r.Auth = fmt.Errorf("the proxy accepted CONNECT, but the echo endpoint didn't answer through it: %w", err)
		case f.Code == CodeHTTPAuth:
			r.Auth = f.Err
		case f.Code == CodeHTTPProxy && answersSOCKS5(ctx, addr, source):
			r.TCPConnect = errors.New("this looks like a SOCKS5 proxy, not an HTTP proxy: import it as a SOCKS5 node")
		default:
			r.TCPConnect = f.Err
		}
		if r.Auth == nil {
			r.Auth = errors.New("not reached")
		}
		r.FixedEgress = errors.New("not reached")
		return r
	}
	r.EgressAddress = ip
	again, err := EchoViaHTTP(ctx, addr, user, pass, echoURL, ca, source)
	switch {
	case err != nil:
		r.FixedEgress = fmt.Errorf("second check failed: %s", Reason(err))
	case again != ip:
		r.FixedEgress = fmt.Errorf("egress address changed between checks: %s, then %s", ip, again)
	}
	return r
}

// EchoViaHTTP fetches the echo endpoint through an HTTP proxy, over a
// CONNECT tunnel, and returns the IP address the control plane saw. The
// host name is passed to the proxy unresolved. A *Failure says why the
// proxy didn't open the tunnel.
func EchoViaHTTP(ctx context.Context, proxyAddr, user, pass, echoURL string, ca *x509.Certificate, source string) (string, error) {
	dial := func(ctx context.Context, _, target string) (net.Conn, error) {
		return DialHTTPProxy(ctx, proxyAddr, target, user, pass, source, ConnectWait)
	}
	return fetchEcho(ctx, dial, echoURL, ca)
}

// DialHTTPProxy dials an HTTP proxy from source, when it is set, and asks
// it with CONNECT for a tunnel to target, a host:port, sending the username
// and password with Basic authentication when user is set. It waits up to
// wait for the answer. The tunnel is returned without its deadline.
func DialHTTPProxy(ctx context.Context, proxyAddr, target, user, pass, source string, wait time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	if source != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
	}
	c, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, dialFailure(err)
	}
	t, err := httpConnect(ctx, c, target, user, pass, wait)
	if err != nil {
		c.Close()
		return nil, err
	}
	return t, nil
}

// httpConnect asks the proxy at the other end of c for a tunnel to target
// and returns it.
func httpConnect(ctx context.Context, c net.Conn, target, user, pass string, wait time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(wait)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline, wait = dl, time.Until(dl)
	}
	c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
	var req strings.Builder
	req.WriteString("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n")
	var token string
	if user != "" {
		token = base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		req.WriteString("Proxy-Authorization: Basic " + token + "\r\n")
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(c, req.String()); err != nil {
		return nil, answerFailure(err, wait)
	}
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		return nil, answerFailure(err, wait)
	}
	switch first[0] {
	case 0x15, 0x16: // a TLS alert or handshake record
		return nil, fail(CodeHTTPProxy, errors.New("this doesn't look like an HTTP proxy: it answered with TLS, as an HTTPS proxy or server does; Catboat connects to HTTP proxies without TLS"))
	case 0x05:
		return nil, fail(CodeHTTPProxy, errors.New("this looks like a SOCKS5 proxy, not an HTTP proxy: import it as a SOCKS5 node"))
	}
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, answerFailure(err, wait)
		}
		return nil, fail(CodeHTTPProxy, errors.New("this doesn't look like an HTTP proxy: its answer to CONNECT isn't an HTTP/1.x status line"))
	}
	if resp.ProtoMajor != 1 {
		return nil, fail(CodeHTTPProxy, errors.New("this doesn't look like an HTTP proxy: its answer to CONNECT isn't an HTTP/1.x status line"))
	}
	switch code := resp.StatusCode; {
	case code >= 200 && code < 300:
		c.SetDeadline(time.Time{})
		return &tunnel{Conn: c, r: br}, nil
	case code == http.StatusProxyAuthRequired && user != "":
		return nil, fail(CodeHTTPAuth, errors.New("the proxy rejected the username or password (407 Proxy Authentication Required)"))
	case code == http.StatusProxyAuthRequired:
		return nil, fail(CodeHTTPAuth, errors.New("the proxy needs a username and password (407)"))
	default:
		return nil, fail(CodeHTTPRefused, fmt.Errorf("the proxy refused CONNECT to %s: %s%s", target, statusLine(resp, token, pass), portHint(target)))
	}
}

// portHint is what to do about a refused CONNECT to a port other than 443,
// which many proxies, stock Squid among them, allow CONNECT to alone.
func portHint(target string) string {
	_, port, err := net.SplitHostPort(target)
	if err != nil || port == "443" {
		return ""
	}
	return ". Many proxies only allow CONNECT to port 443: allow port " + port + " on the proxy, or serve the control plane's echo endpoint on port 443"
}

// answerFailure is why no answer to CONNECT came: none in time, or the
// proxy closed the connection.
func answerFailure(err error, wait time.Duration) *Failure {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		return fail("timeout", fmt.Errorf("no answer to CONNECT within %s s", seconds(wait)))
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE):
		return fail(CodeHTTPProxy, errors.New("this doesn't look like an HTTP proxy: it closed the connection without answering CONNECT"))
	}
	return fail(CodeHTTPProxy, fmt.Errorf("no answer to CONNECT: %w", err))
}

// seconds is a wait in whole seconds, or tenths below one.
func seconds(d time.Duration) string {
	if d >= time.Second {
		return strconv.Itoa(int(d.Round(time.Second).Seconds()))
	}
	return strconv.FormatFloat(d.Round(100*time.Millisecond).Seconds(), 'f', -1, 64)
}

// statusLine is a response's status for people: its code and the proxy's
// reason phrase, printable and short, or the standard phrase without one.
// The credentials sent are masked, should the proxy write them back.
func statusLine(resp *http.Response, secrets ...string) string {
	phrase := strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode)))
	for _, s := range secrets {
		if len(s) >= 4 {
			phrase = strings.ReplaceAll(phrase, s, "***")
		}
	}
	phrase = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, phrase)
	if r := []rune(phrase); len(r) > 60 {
		phrase = string(r[:60]) + "…"
	}
	if phrase == "" {
		phrase = http.StatusText(resp.StatusCode)
	}
	return strings.TrimSpace(strconv.Itoa(resp.StatusCode) + " " + phrase)
}

// tunnel is the connection to the proxy after its answer, read through the
// buffer that may already hold the first bytes from the other end.
type tunnel struct {
	net.Conn
	r *bufio.Reader
}

func (t *tunnel) Read(p []byte) (int, error) { return t.r.Read(p) }

// SOCKSWait bounds the SOCKS5 greeting answersSOCKS5 sends.
var SOCKSWait = 3 * time.Second

// answersSOCKS5 is whether addr answers a SOCKS5 greeting, so a probe can
// say that a Node imported as an HTTP proxy is a SOCKS5 one.
func answersSOCKS5(ctx context.Context, addr, source string) bool {
	d := net.Dialer{Timeout: SOCKSWait}
	if source != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
	}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(SOCKSWait))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return false
	}
	var reply [2]byte
	_, err = io.ReadFull(c, reply[:])
	return err == nil && reply[0] == 5
}

// EchoTarget is the host:port of an echo URL, as a CONNECT names it.
func EchoTarget(echoURL string) (string, error) {
	u, err := url.Parse(echoURL)
	if err != nil {
		return "", err
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	if u.Hostname() == "" || port == "" {
		return "", fmt.Errorf("the echo endpoint %q has no host and port", echoURL)
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

// Reason is an error for people: a Failure's own error without its code.
func Reason(err error) string {
	var f *Failure
	if errors.As(err, &f) {
		return f.Err.Error()
	}
	return err.Error()
}
