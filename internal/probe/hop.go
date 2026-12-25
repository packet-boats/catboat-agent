// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/blake2b"
)

// HopTimeout bounds one hop check: dialing and every handshake.
const HopTimeout = 5 * time.Second

// Hop is one segment's next hop, as a HopCheck names it.
type Hop struct {
	Kind         string // tcp, tls, quic, socks or http_connect
	Address      string // host:port
	ServerName   string
	ALPN         []string
	SPKISHA256   string // hex
	ObfsPassword string
	Username     string
	Password     string
	// ConnectTarget is the host:port an http_connect check asks the proxy
	// for a tunnel to.
	ConnectTarget string
}

// Failure is why a check failed: a short code for the control plane to
// sort on, and the error.
type Failure struct {
	Code string
	Err  error
}

func (f *Failure) Error() string { return f.Code + ": " + f.Err.Error() }
func (f *Failure) Unwrap() error { return f.Err }

func fail(code string, err error) *Failure { return &Failure{Code: code, Err: err} }

// CheckHop checks that a segment's next hop answers, without sending
// traffic through it, from source when it is set. It returns how long the
// handshake took.
func CheckHop(ctx context.Context, h Hop, source string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, HopTimeout)
	defer cancel()
	switch h.Kind {
	case "tcp", "tls", "socks":
	case "quic":
		return checkQUIC(ctx, h, source)
	case "http_connect":
		return checkHTTPConnect(ctx, h, source)
	default:
		return 0, fail("unsupported", fmt.Errorf("hop check kind %q", h.Kind))
	}
	start := time.Now()
	d := net.Dialer{}
	if source != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
	}
	c, err := d.DialContext(ctx, "tcp", h.Address)
	if err != nil {
		return 0, dialFailure(err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	switch h.Kind {
	case "tls":
		tc := tls.Client(c, pinnedTLS(h))
		if err := tc.HandshakeContext(ctx); err != nil {
			var pin *pinError
			if errors.As(err, &pin) {
				return 0, fail("certificate", pin)
			}
			return 0, fail("tls", err)
		}
	case "socks":
		if err := SOCKSHello(c, h.Username, h.Password); err != nil {
			var f *Failure
			if errors.As(err, &f) {
				return 0, f
			}
			return 0, fail("socks_greeting", err)
		}
	}
	return time.Since(start), nil
}

// checkHTTPConnect asks an HTTP proxy for a tunnel to the hop's connect
// target, with its credentials, and closes the tunnel without sending
// anything through it.
func checkHTTPConnect(ctx context.Context, h Hop, source string) (time.Duration, error) {
	if h.ConnectTarget == "" {
		return 0, fail("unsupported", errors.New("an http_connect check needs a target"))
	}
	start := time.Now()
	wait := HopTimeout
	if dl, ok := ctx.Deadline(); ok {
		wait = time.Until(dl)
	}
	c, err := DialHTTPProxy(ctx, h.Address, h.ConnectTarget, h.Username, h.Password, source, wait)
	if err != nil {
		return 0, err
	}
	took := time.Since(start)
	c.Close()
	return took, nil
}

// dialFailure sorts a dial error into timeout, refused or unreachable.
func dialFailure(err error) *Failure {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return fail("refused", err)
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		return fail("timeout", err)
	}
	return fail("unreachable", err)
}

type pinError struct{ got string }

func (e *pinError) Error() string {
	return "the server's certificate is not the link's (public key SHA-256 " + e.got + ")"
}

// pinnedTLS accepts only a certificate whose public key has the hop's
// SHA-256, as the link's outbound does; it checks no chain or name.
func pinnedTLS(h Hop) *tls.Config {
	want := strings.ToLower(h.SPKISHA256)
	return &tls.Config{
		ServerName:         h.ServerName,
		NextProtos:         h.ALPN,
		InsecureSkipVerify: true, // the pin below is the check
		MinVersion:         tls.VersionTLS12,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return &pinError{got: "none"}
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			got := hex.EncodeToString(sum[:])
			if want != "" && got != want {
				return &pinError{got: got}
			}
			return nil
		},
	}
}

// checkQUIC completes a QUIC handshake with a Hysteria2 link and closes
// the connection before any request, so the server never sees an
// authentication attempt.
func checkQUIC(ctx context.Context, h Hop, source string) (time.Duration, error) {
	raddr, err := net.ResolveUDPAddr("udp", h.Address)
	if err != nil {
		return 0, fail("unreachable", err)
	}
	var laddr *net.UDPAddr
	if source != "" {
		laddr = &net.UDPAddr{IP: net.ParseIP(source)}
	}
	uc, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return 0, fail("unreachable", err)
	}
	defer uc.Close()
	var pc net.PacketConn = uc
	if h.ObfsPassword != "" {
		pc = &salamander{PacketConn: uc, psk: []byte(h.ObfsPassword)}
	}
	tc := pinnedTLS(h)
	if len(tc.NextProtos) == 0 {
		tc.NextProtos = []string{"h3"}
	}
	start := time.Now()
	conn, err := quic.Dial(ctx, pc, raddr, tc, &quic.Config{HandshakeIdleTimeout: HopTimeout})
	if err != nil {
		var pin *pinError
		switch {
		case errors.As(err, &pin):
			return 0, fail("certificate", pin)
		case errors.Is(err, context.DeadlineExceeded):
			return 0, fail("timeout", errors.New("no QUIC handshake within "+HopTimeout.String()))
		}
		var idle *quic.IdleTimeoutError
		var hs *quic.HandshakeTimeoutError
		if errors.As(err, &idle) || errors.As(err, &hs) {
			return 0, fail("timeout", err)
		}
		return 0, fail("quic", err)
	}
	took := time.Since(start)
	conn.CloseWithError(0, "")
	return took, nil
}

// salamander obfuscates QUIC packets as Hysteria2's Salamander does: each
// packet is an 8-byte random salt and the payload XORed with
// BLAKE2b-256(password || salt), repeated.
type salamander struct {
	net.PacketConn
	psk []byte
}

const salamanderSalt = 8

func (s *salamander) key(salt []byte) [blake2b.Size256]byte {
	return blake2b.Sum256(append(append([]byte{}, s.psk...), salt...))
}

func (s *salamander) WriteTo(p []byte, addr net.Addr) (int, error) {
	out := make([]byte, salamanderSalt+len(p))
	rand.Read(out[:salamanderSalt])
	k := s.key(out[:salamanderSalt])
	for i, c := range p {
		out[salamanderSalt+i] = c ^ k[i%len(k)]
	}
	if _, err := s.PacketConn.WriteTo(out, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *salamander) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, salamanderSalt+len(p))
	for {
		n, addr, err := s.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if n <= salamanderSalt {
			continue
		}
		k := s.key(buf[:salamanderSalt])
		m := copy(p, buf[salamanderSalt:n])
		for i := 0; i < m; i++ {
			p[i] ^= k[i%len(k)]
		}
		return m, addr, nil
	}
}

// SOCKSHello sends the SOCKS5 greeting and, with a username, the
// authentication, and no CONNECT. Without a username it offers only "no
// authentication".
func SOCKSHello(c net.Conn, user, pass string) error {
	method := byte(0)
	if user != "" {
		method = 2
	}
	if _, err := c.Write([]byte{5, 1, method}); err != nil {
		return fail("socks_greeting", err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return fail("socks_greeting", err)
	}
	if reply[0] != 5 {
		return fail("socks_greeting", fmt.Errorf("not a SOCKS5 server (version %d)", reply[0]))
	}
	if reply[1] != method {
		return fail("socks_auth", fmt.Errorf("the server chose method %d", reply[1]))
	}
	if method == 2 {
		msg := append([]byte{1, byte(len(user))}, user...)
		msg = append(append(msg, byte(len(pass))), pass...)
		if _, err := c.Write(msg); err != nil {
			return fail("socks_auth", err)
		}
		if _, err := io.ReadFull(c, reply[:]); err != nil {
			return fail("socks_auth", err)
		}
		if reply[1] != 0 {
			return fail("socks_auth", errors.New("the server refused the username and password"))
		}
	}
	return nil
}

// UDPEchoVia sends a datagram to the UDP echo endpoint through a SOCKS5
// proxy (UDP ASSOCIATE), as a device's UDP takes the route, and returns the
// source address the echo saw. It tries three times. moved is the bytes
// sent and received, on the control connection and in datagrams.
func UDPEchoVia(ctx context.Context, socksAddr, user, pass, echoAddr string, token []byte) (observed string, moved uint64, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	a, moved, err := associate(ctx, socksAddr, user, pass, "")
	if err != nil {
		return "", moved, err
	}
	defer a.Close()
	observed, sent, err := a.echo(ctx, echoAddr, token)
	if err == nil && observed == "" {
		err = fail("udp", fmt.Errorf("no answer from the UDP echo at %s through the route", echoAddr))
	}
	return observed, a.control.Bytes() + sent, err
}

// association is a SOCKS5 UDP association: it lasts as long as its control
// connection.
type association struct {
	control *CountingConn
	udp     *net.UDPConn
	relay   *net.UDPAddr // where the proxy takes datagrams
}

func (a *association) Close() {
	a.udp.Close()
	a.control.Close()
}

// associate asks a SOCKS5 proxy for a UDP association, from source when it
// is set. Like the engine, it sends datagrams to the address the proxy
// gives, or, when that is unspecified, to the proxy's own address. On an
// error, moved is the bytes of the control connection.
func associate(ctx context.Context, addr, user, pass, source string) (a *association, moved uint64, err error) {
	d := net.Dialer{}
	var laddr *net.UDPAddr
	if source != "" {
		ip := net.ParseIP(source)
		d.LocalAddr, laddr = &net.TCPAddr{IP: ip}, &net.UDPAddr{IP: ip}
	}
	tcp, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, 0, fail("path", err)
	}
	cc := &CountingConn{Conn: tcp}
	defer func() {
		if err != nil {
			moved = cc.Bytes()
			cc.Close()
		}
	}()
	if dl, ok := ctx.Deadline(); ok {
		cc.SetDeadline(dl)
	}
	if err := SOCKSHello(cc, user, pass); err != nil {
		return nil, 0, err
	}
	// From any address: which one this Host uses is not known behind NAT.
	if _, err := cc.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, 0, fail("path", err)
	}
	relay, err := readSOCKSReply(ctx, cc)
	if err != nil {
		return nil, 0, fail("udp", err)
	}
	if relay.IP.IsUnspecified() {
		relay.IP = tcp.RemoteAddr().(*net.TCPAddr).IP
	}
	uc, err := net.DialUDP("udp", laddr, relay)
	if err != nil {
		return nil, 0, fail("udp", err)
	}
	return &association{control: cc, udp: uc, relay: relay}, 0, nil
}

// echo sends a datagram for the UDP echo endpoint through the association,
// up to three times, and returns the source address the echo saw, or
// nothing when no answer came. moved is the bytes of the datagrams.
func (a *association) echo(ctx context.Context, echoAddr string, token []byte) (observed string, moved uint64, err error) {
	host, portStr, err := net.SplitHostPort(echoAddr)
	if err != nil {
		return "", 0, fail("udp", err)
	}
	port, _ := strconv.Atoi(portStr)
	hdr := []byte{0, 0, 0}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		hdr = append(append(hdr, 1), ip.To4()...)
	} else if ip != nil {
		hdr = append(append(hdr, 4), ip.To16()...)
	} else {
		hdr = append(append(hdr, 3, byte(len(host))), host...)
	}
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(port))
	req := make([]byte, UDPEchoRequestSize)
	copy(req, UDPEchoMagic)
	copy(req[len(UDPEchoMagic):], token)
	want := append([]byte(UDPEchoMagic), token...)
	pkt := append(append([]byte{}, hdr...), req...)
	buf := make([]byte, 2048)
	for try := 0; try < 3 && ctx.Err() == nil; try++ {
		if _, err := a.udp.Write(pkt); err != nil {
			return "", moved, fail("udp", err)
		}
		moved += uint64(len(pkt))
		a.udp.SetReadDeadline(time.Now().Add(udpEchoWait))
		for {
			n, err := a.udp.Read(buf)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			if err != nil {
				return "", moved, fail("udp", err)
			}
			moved += uint64(n)
			payload, ok := socksUDPPayload(buf[:n])
			if !ok || len(payload) < len(want) || string(payload[:len(want)]) != string(want) {
				continue
			}
			h, _, err := net.SplitHostPort(string(payload[len(want):]))
			if err != nil || net.ParseIP(h) == nil {
				return "", moved, fail("udp", fmt.Errorf("the UDP echo answered %q", payload[len(want):]))
			}
			return h, moved, nil
		}
	}
	return "", moved, nil
}

// udpEchoWait is how long each try waits for the UDP echo's answer.
var udpEchoWait = 2 * time.Second

// socksReplies are the reasons a SOCKS5 server gives (RFC 1928).
var socksReplies = map[byte]string{1: "general failure", 2: "not allowed by its rules", 3: "network unreachable",
	4: "host unreachable", 5: "connection refused", 6: "TTL expired", 7: "command not supported", 8: "address type not supported"}

// readSOCKSReply reads the reply to UDP ASSOCIATE and returns its bound
// address.
func readSOCKSReply(ctx context.Context, r io.Reader) (*net.UDPAddr, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, fmt.Errorf("no answer to UDP ASSOCIATE: %w", err)
	}
	if h[1] != 0 {
		why := socksReplies[h[1]]
		if why == "" {
			why = "unknown reason"
		}
		return nil, fmt.Errorf("UDP ASSOCIATE refused: %s (reply %d)", why, h[1])
	}
	var ip net.IP
	switch h[3] {
	case 1:
		ip = make(net.IP, 4)
	case 4:
		ip = make(net.IP, 16)
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return nil, err
		}
		name := make([]byte, l[0])
		if _, err := io.ReadFull(r, name); err != nil {
			return nil, err
		}
		if ip = net.ParseIP(string(name)); ip == nil && len(name) > 0 {
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", string(name))
			if err != nil {
				return nil, fmt.Errorf("the relay address the proxy gave: %w", err)
			}
			ip = ips[0]
		}
	default:
		return nil, fmt.Errorf("unknown address type %d", h[3])
	}
	if h[3] != 3 {
		if _, err := io.ReadFull(r, ip); err != nil {
			return nil, err
		}
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return nil, err
	}
	if ip == nil {
		ip = net.IPv4zero
	}
	return &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(p[:]))}, nil
}

// socksUDPPayload strips the SOCKS5 UDP header.
func socksUDPPayload(b []byte) ([]byte, bool) {
	if len(b) < 4 || b[2] != 0 {
		return nil, false
	}
	switch b[3] {
	case 1:
		if len(b) < 10 {
			return nil, false
		}
		return b[10:], true
	case 4:
		if len(b) < 22 {
			return nil, false
		}
		return b[22:], true
	case 3:
		if len(b) < 5 || len(b) < 7+int(b[4]) {
			return nil, false
		}
		return b[7+int(b[4]):], true
	}
	return nil, false
}

// CountingConn counts the bytes read and written, which can happen at the
// same time.
type CountingConn struct {
	net.Conn
	n atomic.Uint64
}

func (c *CountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n.Add(uint64(n))
	return n, err
}

func (c *CountingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.n.Add(uint64(n))
	return n, err
}

// Bytes is what was read and written so far.
func (c *CountingConn) Bytes() uint64 { return c.n.Load() }
