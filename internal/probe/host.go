// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"
)

// The UDP echo endpoint, which the control plane serves on the port of its
// Agent listener: a request is UDPEchoMagic, a one-time token and padding,
// UDPEchoRequestSize bytes or more; the answer is UDPEchoMagic, the token and
// the source address the control plane saw ("ip:port"). An answer is never
// longer than its request, so the endpoint can't amplify traffic.
const (
	UDPEchoMagic       = "CBU1"
	UDPEchoRequestSize = 128
)

// Reach is what a probe of the Host's own reach found: the source address
// the echo endpoint saw, or why it failed. Inconclusive marks a failure
// that doesn't show the Host can't do it, such as an echo endpoint that
// didn't answer: the block may be on the control plane's side.
type Reach struct {
	Value        string
	Err          error
	Inconclusive bool
}

// UDPOutbound sends a datagram to the UDP echo endpoint from this Host, from
// source when it is set, as an exit Host's direct outbound sends UDP to
// destinations. It tries three times.
func UDPOutbound(ctx context.Context, echoAddr string, token []byte, source string) Reach {
	raddr, err := net.ResolveUDPAddr("udp4", echoAddr)
	if err != nil {
		return Reach{Err: err, Inconclusive: true}
	}
	var laddr *net.UDPAddr
	if source != "" {
		laddr = &net.UDPAddr{IP: net.ParseIP(source)}
	}
	conn, err := net.DialUDP("udp4", laddr, raddr)
	if err != nil {
		return Reach{Err: err}
	}
	defer conn.Close()
	req := make([]byte, UDPEchoRequestSize)
	copy(req, UDPEchoMagic)
	copy(req[len(UDPEchoMagic):], token)
	want := append([]byte(UDPEchoMagic), token...)
	buf := make([]byte, UDPEchoRequestSize)
	for try := 0; try < 3 && ctx.Err() == nil; try++ {
		if _, err := conn.Write(req); err != nil {
			return Reach{Err: err}
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			n, err := conn.Read(buf)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			if err != nil {
				// Refused: nothing listens for UDP on the control plane.
				return Reach{Err: fmt.Errorf("the UDP echo at %s: %w", echoAddr, err), Inconclusive: true}
			}
			if !bytes.HasPrefix(buf[:n], want) {
				continue
			}
			host, _, err := net.SplitHostPort(string(buf[len(want):n]))
			if err != nil || net.ParseIP(host) == nil {
				return Reach{Err: fmt.Errorf("the UDP echo at %s answered %q", echoAddr, buf[len(want):n]), Inconclusive: true}
			}
			return Reach{Value: host}
		}
	}
	return Reach{Err: fmt.Errorf("no answer from the UDP echo at %s", echoAddr), Inconclusive: true}
}

// IPv6Egress fetches the echo endpoint over IPv6 only. A Host without a
// global IPv6 address fails. One that has an address but can't fetch it is
// inconclusive, because the echo endpoint may have no IPv6 address. addrs
// lists the Host's interface addresses; nil means net.InterfaceAddrs.
func IPv6Egress(ctx context.Context, echoURL string, ca *x509.Certificate, addrs func() ([]net.Addr, error)) Reach {
	if addrs == nil {
		addrs = net.InterfaceAddrs
	}
	list, err := addrs()
	if err != nil {
		return Reach{Err: err, Inconclusive: true}
	}
	if !hasGlobalIPv6(list) {
		return Reach{Err: errors.New("the Host has no global IPv6 address")}
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	ip, err := fetchEcho(ctx, func(ctx context.Context, _, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp6", addr)
	}, echoURL, ca)
	if err != nil {
		return Reach{Err: fmt.Errorf("the echo endpoint over IPv6: %w", err), Inconclusive: true}
	}
	return Reach{Value: ip}
}

// hasGlobalIPv6 reports whether a list holds a global unicast IPv6 address
// that is not a unique local one (fc00::/7).
func hasGlobalIPv6(addrs []net.Addr) bool {
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if ok && n.IP.To4() == nil && n.IP.IsGlobalUnicast() && !n.IP.IsPrivate() {
			return true
		}
	}
	return false
}
