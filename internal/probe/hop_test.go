// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// selfSigned returns a certificate for 127.0.0.1 and the hex SHA-256 of
// its public key, as links pin it.
func selfSigned(t *testing.T) (tls.Certificate, string, []byte, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "link"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"link.example"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	kb, _ := x509.MarshalECPrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, hex.EncodeToString(sum[:]), certPEM, keyPEM
}

func failureCode(err error) string {
	var f *Failure
	if errors.As(err, &f) {
		return f.Code
	}
	return ""
}

func TestCheckHopTCP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if _, err := CheckHop(context.Background(), Hop{Kind: "tcp", Address: l.Addr().String()}, ""); err != nil {
		t.Fatalf("tcp hop: %v", err)
	}
	addr := l.Addr().String()
	l.Close()
	_, err = CheckHop(context.Background(), Hop{Kind: "tcp", Address: addr}, "")
	if failureCode(err) != "refused" {
		t.Fatalf("closed port: %v, want refused", err)
	}
	if _, err := CheckHop(context.Background(), Hop{Kind: "wireguard", Address: addr}, ""); failureCode(err) != "unsupported" {
		t.Fatalf("unknown kind: %v", err)
	}
}

func TestCheckHopTLSPin(t *testing.T) {
	pair, pin, _, _ := selfSigned(t)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	h := Hop{Kind: "tls", Address: l.Addr().String(), ALPN: []string{"http/1.1"}, SPKISHA256: pin}
	if _, err := CheckHop(context.Background(), h, ""); err != nil {
		t.Fatalf("pinned TLS hop: %v", err)
	}
	h.SPKISHA256 = hex.EncodeToString(make([]byte, 32))
	if _, err := CheckHop(context.Background(), h, ""); failureCode(err) != "certificate" {
		t.Fatalf("wrong pin: %v, want certificate", err)
	}
}

// socksServer answers the greeting and the username and password, and
// counts CONNECTs, which a hop check must never send.
func socksServer(t *testing.T, user, pass string) (string, *int) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	connects := new(int)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var g [3]byte
				if _, err := io.ReadFull(c, g[:]); err != nil {
					return
				}
				c.Write([]byte{5, 2})
				var h [2]byte
				if _, err := io.ReadFull(c, h[:]); err != nil {
					return
				}
				u := make([]byte, h[1])
				io.ReadFull(c, u)
				var pl [1]byte
				io.ReadFull(c, pl[:])
				p := make([]byte, pl[0])
				io.ReadFull(c, p)
				if string(u) != user || string(p) != pass {
					c.Write([]byte{1, 1})
					return
				}
				c.Write([]byte{1, 0})
				var req [4]byte
				if n, _ := io.ReadFull(c, req[:]); n > 0 {
					*connects++
				}
			}()
		}
	}()
	return l.Addr().String(), connects
}

func TestCheckHopSOCKS(t *testing.T) {
	addr, connects := socksServer(t, "u", "secret")
	if _, err := CheckHop(context.Background(), Hop{Kind: "socks", Address: addr, Username: "u", Password: "secret"}, ""); err != nil {
		t.Fatalf("socks hop: %v", err)
	}
	if _, err := CheckHop(context.Background(), Hop{Kind: "socks", Address: addr, Username: "u", Password: "wrong"}, ""); failureCode(err) != "socks_auth" {
		t.Fatalf("wrong password: %v, want socks_auth", err)
	}
	if _, err := CheckHop(context.Background(), Hop{Kind: "socks", Address: addr}, ""); failureCode(err) != "socks_auth" {
		t.Fatalf("no username for a Node that wants one: %v, want socks_auth", err)
	}
	time.Sleep(100 * time.Millisecond)
	if *connects != 0 {
		t.Fatalf("a hop check sent %d CONNECTs", *connects)
	}
}

func quicServer(t *testing.T, obfs string) (string, string) {
	pair, pin, _, _ := selfSigned(t)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var pc net.PacketConn = uc
	if obfs != "" {
		pc = &salamander{PacketConn: uc, psk: []byte(obfs)}
	}
	l, err := quic.Listen(pc, &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); uc.Close() })
	go func() {
		for {
			c, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
	return uc.LocalAddr().String(), pin
}

func TestCheckHopQUIC(t *testing.T) {
	addr, pin := quicServer(t, "")
	if _, err := CheckHop(context.Background(), Hop{Kind: "quic", Address: addr, ALPN: []string{"h3"}, SPKISHA256: pin}, ""); err != nil {
		t.Fatalf("QUIC hop: %v", err)
	}
	if _, err := CheckHop(context.Background(), Hop{Kind: "quic", Address: addr, ALPN: []string{"h3"}, SPKISHA256: hex.EncodeToString(make([]byte, 32))}, ""); failureCode(err) != "certificate" {
		t.Fatalf("wrong pin: %v, want certificate", err)
	}

	oaddr, opin := quicServer(t, "obfs-password")
	if _, err := CheckHop(context.Background(), Hop{Kind: "quic", Address: oaddr, SPKISHA256: opin, ObfsPassword: "obfs-password"}, ""); err != nil {
		t.Fatalf("obfuscated QUIC hop: %v", err)
	}
	if testing.Short() {
		return
	}
	// Without the password the packets are noise to the server: no answer.
	if _, err := CheckHop(context.Background(), Hop{Kind: "quic", Address: oaddr, SPKISHA256: opin}, ""); failureCode(err) != "timeout" {
		t.Fatalf("obfuscated server, plain client: %v, want timeout", err)
	}
}

func TestSalamanderRoundTrip(t *testing.T) {
	a, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	b, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer a.Close()
	defer b.Close()
	sa := &salamander{PacketConn: a, psk: []byte("pw")}
	sb := &salamander{PacketConn: b, psk: []byte("pw")}
	msg := []byte("a QUIC packet, more or less, longer than thirty-two bytes")
	if _, err := sa.WriteTo(msg, b.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	// On the wire it is salt and noise.
	raw := make([]byte, 200)
	b.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := b.ReadFrom(raw)
	if err != nil || n != len(msg)+8 || string(raw[8:n]) == string(msg) {
		t.Fatalf("wire packet: %d bytes, err %v", n, err)
	}
	sa.WriteTo(msg, b.LocalAddr())
	got := make([]byte, 200)
	b.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = sb.ReadFrom(got)
	if err != nil || string(got[:n]) != string(msg) {
		t.Fatalf("decoded %q, err %v", got[:n], err)
	}
}

// TestEngineChecks runs the hop and path checks against the real engine:
// a Trojan and an obfuscated Hysteria2 inbound as links, and a SOCKS probe
// inbound with a direct outbound as a route's entry. Set
// CATBOAT_TEST_SINGBOX to a sing-box (Chantey) binary.
func TestEngineChecks(t *testing.T) {
	bin := os.Getenv("CATBOAT_TEST_SINGBOX")
	if bin == "" {
		t.Skip("CATBOAT_TEST_SINGBOX is not set")
	}
	_, pin, certPEM, keyPEM := selfSigned(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "cert.pem"), certPEM, 0o600)
	os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o600)
	free := func(network string) int {
		if network == "udp" {
			c, _ := net.ListenPacket("udp", "127.0.0.1:0")
			defer c.Close()
			return c.LocalAddr().(*net.UDPAddr).Port
		}
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	trojanPort, hy2Port, socksPort, httpPort := free("tcp"), free("udp"), free("tcp"), free("tcp")
	tlsConf := map[string]any{"enabled": true, "certificate_path": filepath.Join(dir, "cert.pem"), "key_path": filepath.Join(dir, "key.pem")}
	withALPN := func(alpn string) map[string]any {
		c := map[string]any{"alpn": []string{alpn}}
		for k, v := range tlsConf {
			c[k] = v
		}
		return c
	}
	cfg := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{
			map[string]any{"type": "trojan", "tag": "trojan", "listen": "127.0.0.1", "listen_port": trojanPort,
				"users": []any{map[string]any{"name": "link", "password": "link-password"}}, "tls": withALPN("http/1.1")},
			map[string]any{"type": "hysteria2", "tag": "hy2", "listen": "127.0.0.1", "listen_port": hy2Port,
				"users": []any{map[string]any{"name": "link", "password": "link-password"}}, "tls": withALPN("h3"),
				"obfs": map[string]any{"type": "salamander", "password": "obfs-password"}},
			map[string]any{"type": "socks", "tag": "probe", "listen": "127.0.0.1", "listen_port": socksPort,
				"users": []any{map[string]any{"username": "probe", "password": "probe-password"}}},
			// An external HTTP proxy Node, as the engine runs one.
			map[string]any{"type": "http", "tag": "http-node", "listen": "127.0.0.1", "listen_port": httpPort,
				"users": []any{map[string]any{"username": "exit", "password": "http-node-password"}}},
		},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	}
	raw, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, raw, 0o600)
	cmd := exec.Command(bin, "run", "-c", cfgPath)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)))
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("engine did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}
	ctx := context.Background()
	at := func(p int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(p)) }

	if _, err := CheckHop(ctx, Hop{Kind: "tls", Address: at(trojanPort), ALPN: []string{"http/1.1"}, SPKISHA256: pin}, ""); err != nil {
		t.Errorf("Trojan link: %v", err)
	}
	if _, err := CheckHop(ctx, Hop{Kind: "quic", Address: at(hy2Port), ALPN: []string{"h3"}, SPKISHA256: pin, ObfsPassword: "obfs-password"}, ""); err != nil {
		t.Errorf("obfuscated Hysteria2 link: %v", err)
	}
	if _, err := CheckHop(ctx, Hop{Kind: "socks", Address: at(socksPort), Username: "probe", Password: "probe-password"}, ""); err != nil {
		t.Errorf("SOCKS5 greeting and authentication: %v", err)
	}

	// The whole route: an HTTPS echo through the probe inbound.
	echo := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintf(w, `{"ip":%q}`, host)
	}))
	defer echo.Close()
	ip, moved, err := EchoPath(ctx, at(socksPort), "probe", "probe-password", echo.URL, echo.Certificate())
	if err != nil || ip != "127.0.0.1" || moved == 0 {
		t.Errorf("path: ip %q, %d bytes, err %v", ip, moved, err)
	}
	if _, _, err := EchoPath(ctx, at(socksPort), "probe", "wrong", echo.URL, echo.Certificate()); err == nil {
		t.Error("path with the wrong probe password succeeded")
	}

	// An HTTP proxy Node: the probe over a CONNECT tunnel, and the hop
	// check's CONNECT alone.
	echoTarget, _ := EchoTarget(echo.URL)
	if r := HTTPProxy(ctx, at(httpPort), "exit", "http-node-password", echo.URL, echo.Certificate(), ""); r.TCPConnect != nil || r.Auth != nil ||
		r.EgressAddress != "127.0.0.1" || r.FixedEgress != nil {
		t.Errorf("HTTP proxy probe: %+v", r)
	}
	if r := HTTPProxy(ctx, at(httpPort), "exit", "wrong", echo.URL, echo.Certificate(), ""); r.TCPConnect != nil ||
		r.Auth == nil || r.Auth.Error() != "the proxy rejected the username or password (407 Proxy Authentication Required)" {
		t.Errorf("HTTP proxy probe with the wrong password: %+v", r)
	}
	if _, err := CheckHop(ctx, Hop{Kind: "http_connect", Address: at(httpPort), Username: "exit", Password: "http-node-password", ConnectTarget: echoTarget}, ""); err != nil {
		t.Errorf("HTTP proxy CONNECT: %v", err)
	}
	if _, err := CheckHop(ctx, Hop{Kind: "http_connect", Address: at(httpPort), Username: "exit", Password: "wrong", ConnectTarget: echoTarget}, ""); failureCode(err) != CodeHTTPAuth {
		t.Errorf("HTTP proxy CONNECT with the wrong password: %v, want %s", err, CodeHTTPAuth)
	}

	// UDP through the probe inbound to a UDP echo in HostProbe's format.
	uc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer uc.Close()
	token := []byte("0123456789abcdef")
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < len(UDPEchoMagic)+len(token) {
				continue
			}
			ans := append(append([]byte(UDPEchoMagic), token...), from.String()...)
			uc.WriteToUDP(ans[:min(len(ans), n)], from)
		}
	}()
	ip, moved, err = UDPEchoVia(ctx, at(socksPort), "probe", "probe-password", uc.LocalAddr().String(), token)
	if err != nil || ip != "127.0.0.1" || moved == 0 {
		t.Errorf("UDP path: ip %q, %d bytes, err %v", ip, moved, err)
	}
}
