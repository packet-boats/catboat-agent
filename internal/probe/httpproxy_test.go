// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	proxyUser = "exit"
	proxyPass = "hunter2-proxy-password"
)

// connectProxy is an HTTP proxy that answers CONNECT with Basic
// authentication and tunnels to the target. answer, when set, is its whole
// answer to every request instead; silent answers nothing.
type connectProxy struct {
	user, pass string
	answer     string
	silent     bool // reads and never answers
	hangUp     bool // reads the request and closes the connection

	mu      sync.Mutex
	targets []string     // the CONNECT targets, in order
	auths   []string     // the Proxy-Authorization values seen
	relayed atomic.Int64 // bytes clients sent through tunnels
}

func (p *connectProxy) start(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return l.Addr().String()
}

func (p *connectProxy) serve(c net.Conn) {
	defer c.Close()
	if p.silent {
		io.Copy(io.Discard, c)
		return
	}
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	p.mu.Lock()
	p.targets = append(p.targets, req.Host)
	p.auths = append(p.auths, req.Header.Get("Proxy-Authorization"))
	p.mu.Unlock()
	if p.hangUp {
		return
	}
	if p.answer != "" {
		io.WriteString(c, p.answer)
		return
	}
	if req.Method != http.MethodConnect {
		io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
		return
	}
	if p.user != "" {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(p.user+":"+p.pass))
		if req.Header.Get("Proxy-Authorization") != want {
			io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"lab\"\r\n\r\n")
			return
		}
	}
	up, err := net.Dial("tcp", req.Host)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	go func() {
		n, _ := io.Copy(up, br)
		p.relayed.Add(n)
		up.(*net.TCPConn).CloseWrite()
	}()
	io.Copy(c, up)
}

func (p *connectProxy) seen() (targets, auths []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...), append([]string(nil), p.auths...)
}

// echoServer answers as the control plane's echo endpoint: the address it
// saw the request come from.
func echoServer(t *testing.T) (string, string) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		json.NewEncoder(w).Encode(Echo{IP: host})
	}))
	t.Cleanup(s.Close)
	target, err := EchoTarget(s.URL + "/v1/echo")
	if err != nil {
		t.Fatal(err)
	}
	return s.URL + "/v1/echo", target
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// noSecret fails when the password, or the credentials as sent, appear in
// any of the texts.
func noSecret(t *testing.T, texts ...string) {
	t.Helper()
	token := base64.StdEncoding.EncodeToString([]byte(proxyUser + ":" + proxyPass))
	for _, s := range texts {
		if strings.Contains(s, proxyPass) || strings.Contains(s, token) {
			t.Errorf("a reason holds the password: %q", s)
		}
	}
}

func TestHTTPProxyProbe(t *testing.T) {
	echoURL, target := echoServer(t)
	p := &connectProxy{user: proxyUser, pass: proxyPass}
	addr := p.start(t)
	ctx := context.Background()

	r := HTTPProxy(ctx, addr, proxyUser, proxyPass, echoURL, nil, "")
	if r.TCPConnect != nil || r.Auth != nil || r.EgressAddress != "127.0.0.1" || r.FixedEgress != nil {
		t.Fatalf("right password: %+v", r)
	}
	targets, auths := p.seen()
	if len(targets) != 2 || targets[0] != target || targets[1] != target {
		t.Errorf("CONNECT targets %v, want the echo endpoint %s twice", targets, target)
	}
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte(proxyUser+":"+proxyPass)); auths[0] != want {
		t.Errorf("Proxy-Authorization %q", auths[0])
	}

	r = HTTPProxy(ctx, addr, proxyUser, "wrong-password", echoURL, nil, "")
	if r.TCPConnect != nil || errText(r.Auth) != "the proxy rejected the username or password (407 Proxy Authentication Required)" || r.EgressAddress != "" {
		t.Errorf("wrong password: %+v", r)
	}
	r = HTTPProxy(ctx, addr, "", "", echoURL, nil, "")
	if r.TCPConnect != nil || errText(r.Auth) != "the proxy needs a username and password (407)" {
		t.Errorf("no username: %+v", r)
	}
	if _, auths := p.seen(); auths[len(auths)-1] != "" {
		t.Errorf("sent credentials without a username: %q", auths[len(auths)-1])
	}

	open := &connectProxy{}
	if r := HTTPProxy(ctx, open.start(t), "", "", echoURL, nil, ""); r.TCPConnect != nil || r.Auth != nil || r.EgressAddress != "127.0.0.1" {
		t.Errorf("a proxy without authentication: %+v", r)
	}
}

func TestHTTPProxyProbeFailures(t *testing.T) {
	echoURL, target := echoServer(t)
	_, port, _ := net.SplitHostPort(target)
	hint := ". Many proxies only allow CONNECT to port 443: allow port " + port + " on the proxy, or serve the control plane's echo endpoint on port 443"
	ctx := context.Background()
	defer func(w, s time.Duration) { ConnectWait, SOCKSWait = w, s }(ConnectWait, SOCKSWait)
	ConnectWait, SOCKSWait = 300*time.Millisecond, 300*time.Millisecond

	socks, _ := socksServer(t, "u", "p")
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	nothing := closed.Addr().String()
	closed.Close()

	for _, c := range []struct {
		name  string
		addr  string
		proxy *connectProxy
		want  string // TCPConnect's error
	}{
		{"403", "", &connectProxy{answer: "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"}, "the proxy refused CONNECT to " + target + ": 403 Forbidden" + hint},
		{"405 without a phrase", "", &connectProxy{answer: "HTTP/1.1 405\r\n\r\n"}, "the proxy refused CONNECT to " + target + ": 405 Method Not Allowed" + hint},
		{"502", "", &connectProxy{answer: "HTTP/1.0 502 Upstream unreachable\r\n\r\n"}, "the proxy refused CONNECT to " + target + ": 502 Upstream unreachable" + hint},
		{"not HTTP", "", &connectProxy{answer: "SSH-2.0-OpenSSH_9.6\r\n"}, "this doesn't look like an HTTP proxy: its answer to CONNECT isn't an HTTP/1.x status line"},
		{"HTTP/2", "", &connectProxy{answer: "HTTP/2.0 200 OK\r\n\r\n"}, "this doesn't look like an HTTP proxy: its answer to CONNECT isn't an HTTP/1.x status line"},
		{"TLS", "", &connectProxy{answer: "\x15\x03\x03\x00\x02\x02\x46"}, "this doesn't look like an HTTP proxy: it answered with TLS, as an HTTPS proxy or server does; Catboat connects to HTTP proxies without TLS"},
		{"hangs up", "", &connectProxy{hangUp: true}, "this doesn't look like an HTTP proxy: it closed the connection without answering CONNECT"},
		{"silent", "", &connectProxy{silent: true}, "no answer to CONNECT within 0.3 s"},
		{"SOCKS5", socks, nil, "this looks like a SOCKS5 proxy, not an HTTP proxy: import it as a SOCKS5 node"},
	} {
		t.Run(c.name, func(t *testing.T) {
			addr := c.addr
			if c.proxy != nil {
				addr = c.proxy.start(t)
			}
			r := HTTPProxy(ctx, addr, proxyUser, proxyPass, echoURL, nil, "")
			if errText(r.TCPConnect) != c.want || errText(r.Auth) != "not reached" || r.EgressAddress != "" || r.FixedEgress == nil {
				t.Errorf("got tcp_connect %q, auth %q, egress %q; want tcp_connect %q", errText(r.TCPConnect), errText(r.Auth), r.EgressAddress, c.want)
			}
			noSecret(t, errText(r.TCPConnect), errText(r.Auth), errText(r.FixedEgress))
		})
	}

	r := HTTPProxy(ctx, nothing, proxyUser, proxyPass, echoURL, nil, "")
	if !strings.Contains(errText(r.TCPConnect), "connection refused") || errText(r.Auth) != "not reached" {
		t.Errorf("nothing listening: %+v", r)
	}

	// A proxy that opens the tunnel and then sends nothing on: the
	// credentials were taken, but the Node doesn't relay.
	dead := &connectProxy{answer: "HTTP/1.1 200 Connection established\r\n\r\n"}
	r = HTTPProxy(ctx, dead.start(t), proxyUser, proxyPass, echoURL, nil, "")
	if r.TCPConnect != nil || !strings.HasPrefix(errText(r.Auth), "the proxy accepted CONNECT, but the echo endpoint didn't answer through it: ") {
		t.Errorf("a tunnel that carries nothing: %+v", r)
	}
}

// TestRefusedPortHint: a CONNECT refused to a port other than 443 says
// what to do, as many proxies allow CONNECT to 443 alone; one refused to
// 443 has nothing to add.
func TestRefusedPortHint(t *testing.T) {
	addr := (&connectProxy{answer: "HTTP/1.1 403 Forbidden\r\n\r\n"}).start(t)
	ctx := context.Background()
	_, err := DialHTTPProxy(ctx, addr, "cp.example.com:8444", proxyUser, proxyPass, "", time.Second)
	if want := "the proxy refused CONNECT to cp.example.com:8444: 403 Forbidden. Many proxies only allow CONNECT to port 443: allow port 8444 on the proxy, or serve the control plane's echo endpoint on port 443"; Reason(err) != want || failureCode(err) != CodeHTTPRefused {
		t.Errorf("to 8444: %v\nwant %s", err, want)
	}
	_, err = DialHTTPProxy(ctx, addr, "cp.example.com:443", proxyUser, proxyPass, "", time.Second)
	if want := "the proxy refused CONNECT to cp.example.com:443: 403 Forbidden"; Reason(err) != want {
		t.Errorf("to 443: %v, want %s", err, want)
	}
	// The 30-second check says the same.
	_, err = CheckHop(ctx, Hop{Kind: "http_connect", Address: addr, Username: proxyUser, Password: proxyPass, ConnectTarget: "cp.example.com:8444"}, "")
	if failureCode(err) != CodeHTTPRefused || !strings.HasSuffix(errText(err), "allow port 8444 on the proxy, or serve the control plane's echo endpoint on port 443") {
		t.Errorf("hop check to 8444: %v", err)
	}
	noSecret(t, errText(err))
}

// TestHTTPProxyReflectsCredentials checks that a proxy that writes the
// request's credentials into its status line gets them back masked.
func TestHTTPProxyReflectsCredentials(t *testing.T) {
	echoURL, _ := echoServer(t)
	token := base64.StdEncoding.EncodeToString([]byte(proxyUser + ":" + proxyPass))
	p := &connectProxy{answer: "HTTP/1.1 403 denied Basic " + token + " " + proxyPass + "\r\n\r\n"}
	r := HTTPProxy(context.Background(), p.start(t), proxyUser, proxyPass, echoURL, nil, "")
	if !strings.Contains(errText(r.TCPConnect), "403 denied") {
		t.Fatalf("tcp_connect %v", r.TCPConnect)
	}
	noSecret(t, errText(r.TCPConnect))
}

func TestCheckHopHTTPConnect(t *testing.T) {
	_, target := echoServer(t)
	p := &connectProxy{user: proxyUser, pass: proxyPass}
	addr := p.start(t)
	ctx := context.Background()
	hop := Hop{Kind: "http_connect", Address: addr, Username: proxyUser, Password: proxyPass, ConnectTarget: target}
	if _, err := CheckHop(ctx, hop, ""); err != nil {
		t.Fatalf("http_connect hop: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if targets, _ := p.seen(); len(targets) != 1 || targets[0] != target {
		t.Errorf("CONNECT targets %v", targets)
	}
	if n := p.relayed.Load(); n != 0 {
		t.Errorf("a hop check sent %d bytes through the tunnel", n)
	}

	wrong := hop
	wrong.Password = "wrong"
	_, err := CheckHop(ctx, wrong, "")
	if failureCode(err) != CodeHTTPAuth || !strings.Contains(errText(err), "rejected the username or password") {
		t.Errorf("wrong password: %v, want %s", err, CodeHTTPAuth)
	}
	noUser := hop
	noUser.Username, noUser.Password = "", ""
	if _, err := CheckHop(ctx, noUser, ""); failureCode(err) != CodeHTTPAuth || !strings.Contains(errText(err), "needs a username and password") {
		t.Errorf("no username: %v, want %s", err, CodeHTTPAuth)
	}

	refused := hop
	refused.Address = (&connectProxy{answer: "HTTP/1.1 403 Forbidden\r\n\r\n"}).start(t)
	if _, err := CheckHop(ctx, refused, ""); failureCode(err) != CodeHTTPRefused {
		t.Errorf("403: %v, want %s", err, CodeHTTPRefused)
	}
	garbage := hop
	garbage.Address = (&connectProxy{answer: "220 smtp.example ESMTP\r\n"}).start(t)
	if _, err := CheckHop(ctx, garbage, ""); failureCode(err) != CodeHTTPProxy {
		t.Errorf("not HTTP: %v, want %s", err, CodeHTTPProxy)
	}
	silent := hop
	silent.Address = (&connectProxy{silent: true}).start(t)
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, err := CheckHop(short, silent, ""); failureCode(err) != "timeout" || !strings.Contains(errText(err), "no answer to CONNECT within 0.3 s") {
		t.Errorf("silent: %v, want timeout", err)
	}
	gone, _ := net.Listen("tcp", "127.0.0.1:0")
	down := hop
	down.Address = gone.Addr().String()
	gone.Close()
	if _, err := CheckHop(ctx, down, ""); failureCode(err) != "refused" {
		t.Errorf("nothing listening: %v, want refused", err)
	}
	if _, err := CheckHop(ctx, Hop{Kind: "http_connect", Address: addr}, ""); failureCode(err) != "unsupported" {
		t.Errorf("no target: %v, want unsupported", err)
	}
	for _, h := range []Hop{wrong, noUser, refused, garbage, silent, down} {
		short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		_, err := CheckHop(short, h, "")
		cancel()
		noSecret(t, errText(err))
	}
}

func TestEchoTarget(t *testing.T) {
	for in, want := range map[string]string{
		"https://cp.example.com/v1/echo":     "cp.example.com:443",
		"http://echo.lab.test:8080/v1/echo":  "echo.lab.test:8080",
		"http://cp.example.com/v1/echo":      "cp.example.com:80",
		"https://[2001:db8::1]:8443/v1/echo": "[2001:db8::1]:8443",
	} {
		if got, err := EchoTarget(in); err != nil || got != want {
			t.Errorf("EchoTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := EchoTarget("/v1/echo"); err == nil {
		t.Error("an echo URL without a host has a target")
	}
}
