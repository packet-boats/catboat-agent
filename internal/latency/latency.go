// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package latency times round trips from this Host to the tenant's other
// Hosts and to external Nodes, and answers the other Hosts' checks. A
// Host's responder listens on one port, TCP and UDP: the other Hosts time
// TCP handshakes to it and count the UDP datagrams it sends back.
package latency

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Magic starts every UDP datagram of a latency check, before the token.
const Magic = "CBL1"

// Responder answers latency checks from the addresses allowed. Configure
// starts it; it runs until Close.
type Responder struct {
	Log    *slog.Logger
	Source string // listen on this address when set, else on every address

	mu    sync.Mutex
	port  uint32
	v6    string // the stable IPv6 address, also listened on with Source
	allow map[netip.Addr]bool
	token []byte
	tcp   []net.Listener
	udp   []net.PacketConn
	err   error
}

// Configure listens on port, or moves to it, and sets whom the responder
// answers. Port 0 stops it. A listener that failed to start is tried again.
// With Source set, the responder listens there and, when v6 is set, on
// that IPv6 address too; otherwise on every address.
func (r *Responder) Configure(port uint32, allow []string, token []byte, v6 string) error {
	set := map[netip.Addr]bool{}
	for _, a := range allow {
		if ip, err := netip.ParseAddr(a); err == nil {
			set[ip.Unmap()] = true
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.allow, r.token = set, slices.Clone(token)
	if r.Source == "" {
		v6 = ""
	}
	if port == r.port && v6 == r.v6 && r.err == nil && (port == 0 || len(r.tcp) > 0) {
		return nil
	}
	r.stop()
	r.port, r.v6, r.err = port, v6, nil
	if port == 0 {
		return nil
	}
	hosts := []string{r.Source}
	if v6 != "" {
		hosts = append(hosts, v6)
	}
	for _, h := range hosts {
		addr := net.JoinHostPort(h, strconv.Itoa(int(port)))
		tcp, err := net.Listen("tcp", addr)
		if err != nil {
			r.stop()
			r.err = err
			return err
		}
		udp, err := net.ListenPacket("udp", addr)
		if err != nil {
			tcp.Close()
			r.stop()
			r.err = err
			return err
		}
		r.tcp, r.udp = append(r.tcp, tcp), append(r.udp, udp)
		go r.serveTCP(tcp)
		go r.serveUDP(udp)
		if r.Log != nil {
			r.Log.Info("answering latency checks", "address", addr, "hosts", len(set))
		}
	}
	return nil
}

// Status is the port the responder listens on, or why it can't.
func (r *Responder) Status() (port uint32, listening bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.port, len(r.tcp) > 0, r.err
}

// Close stops the responder.
func (r *Responder) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stop()
	r.port = 0
}

func (r *Responder) stop() {
	for _, l := range r.tcp {
		l.Close()
	}
	for _, c := range r.udp {
		c.Close()
	}
	r.tcp, r.udp = nil, nil
}

func (r *Responder) allowed(a net.Addr) bool {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.allow[ap.Addr().Unmap()]
}

// serveTCP closes each connection at once: the handshake is what the other
// Host times, and it is over before the connection is accepted.
func (r *Responder) serveTCP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		c.Close()
	}
}

// serveUDP sends back each check from an allowed Host unchanged, so an
// answer is never longer than its request.
func (r *Responder) serveUDP(c net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !r.allowed(from) {
			continue
		}
		r.mu.Lock()
		want := append([]byte(Magic), r.token...)
		r.mu.Unlock()
		if n < len(want)+4 || !bytes.Equal(buf[:len(want)], want) {
			continue
		}
		c.WriteTo(buf[:n], from)
	}
}

// Target is one Host or Node to time.
type Target struct {
	Kind               string // "host", "socks", or "http" and any other: TCP handshakes only
	Address            string // host:port
	Token              []byte
	Username, Password string
	TCPSamples         int
	UDPSamples         int
}

// Result is what one measurement found. RTTs are the TCP handshakes that
// completed, fastest first.
type Result struct {
	Family      string // "ipv4" or "ipv6"
	RTTs        []time.Duration
	TCPSent     int
	UDPSent     int
	UDPReceived int
	Handshake   time.Duration // socks: median of the greeting and authentication
	Err         error
}

// Percentile is the nearest-rank percentile of the RTTs, 0 when there are
// none.
func (r Result) Percentile(p float64) time.Duration {
	if len(r.RTTs) == 0 {
		return 0
	}
	i := int(float64(len(r.RTTs))*p+0.999999) - 1
	return r.RTTs[min(max(i, 0), len(r.RTTs)-1)]
}

// Spacing is the pause between two TCP handshakes, and between two UDP
// datagrams, so a check is never a burst.
var (
	Spacing     = 100 * time.Millisecond
	UDPSpacing  = 20 * time.Millisecond
	DialTimeout = 3 * time.Second
	UDPWait     = time.Second
)

// Measure times the TCP handshakes to the target, from the first of
// sources of the target's family, if any, and for a Host counts the UDP
// datagrams that come back.
func Measure(ctx context.Context, t Target, sources ...string) Result {
	host, port, err := net.SplitHostPort(t.Address)
	if err != nil {
		return Result{Err: err}
	}
	ip, err := resolve(ctx, host)
	if err != nil {
		return Result{Err: err}
	}
	res := Result{Family: "ipv4"}
	if ip.Is6() {
		res.Family = "ipv6"
	}
	addr := net.JoinHostPort(ip.String(), port)
	var local net.IP
	for _, source := range sources {
		if src, err := netip.ParseAddr(source); err == nil && src.Unmap().Is4() == ip.Is4() {
			local = src.Unmap().AsSlice()
			break
		}
	}
	d := net.Dialer{Timeout: DialTimeout}
	if local != nil {
		d.LocalAddr = &net.TCPAddr{IP: local}
	}
	var hands []time.Duration
	var last error
	for i := 0; i < t.TCPSamples && ctx.Err() == nil; i++ {
		if i > 0 {
			sleep(ctx, Spacing)
		}
		res.TCPSent++
		start := time.Now()
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			last = err
			continue
		}
		res.RTTs = append(res.RTTs, time.Since(start))
		if t.Kind == "socks" {
			h, err := socksHello(c, t.Username, t.Password)
			if err != nil {
				last = err
			} else {
				hands = append(hands, h)
			}
		}
		c.Close()
	}
	slices.Sort(res.RTTs)
	if len(hands) > 0 {
		slices.Sort(hands)
		res.Handshake = hands[(len(hands)-1)/2]
	}
	switch {
	case len(res.RTTs) == 0 && last != nil:
		res.Err = last
	case len(res.RTTs) == 0:
		res.Err = ctx.Err()
	case t.Kind == "socks" && len(hands) == 0 && last != nil:
		res.Err = last // reached, but it didn't answer as a SOCKS5 server should
	}
	if t.Kind == "host" && t.UDPSamples > 0 && len(res.RTTs) > 0 {
		var ul *net.UDPAddr
		if local != nil {
			ul = &net.UDPAddr{IP: local}
		}
		res.UDPSent, res.UDPReceived = udpCheck(ctx, ul, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, mustPort(port))), t.Token, t.UDPSamples)
	}
	return res
}

func resolve(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("%s has no address", host)
	}
	return ips[0].Unmap(), nil
}

func mustPort(p string) uint16 {
	n, _ := strconv.Atoi(p)
	return uint16(n)
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// socksHello times the SOCKS5 greeting and, with a username, the
// authentication. It sends no CONNECT. Without a username it offers only
// "no authentication"; a Node that wants a password answers that none of
// the methods will do (0xFF), which still completes the greeting. So a Host
// that doesn't dial the Node, and isn't given its password, times it too.
func socksHello(c net.Conn, user, pass string) (time.Duration, error) {
	c.SetDeadline(time.Now().Add(DialTimeout))
	start := time.Now()
	method := byte(0)
	if user != "" {
		method = 2
	}
	if _, err := c.Write([]byte{5, 1, method}); err != nil {
		return 0, err
	}
	var reply [2]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return 0, fmt.Errorf("socks5 greeting: %w", err)
	}
	if reply[0] != 5 || reply[1] != method && !(method == 0 && reply[1] == 0xff) {
		return 0, fmt.Errorf("socks5 greeting: the server chose method %d", reply[1])
	}
	if method == 2 {
		msg := append([]byte{1, byte(len(user))}, user...)
		msg = append(append(msg, byte(len(pass))), pass...)
		if _, err := c.Write(msg); err != nil {
			return 0, err
		}
		if _, err := io.ReadFull(c, reply[:]); err != nil {
			return 0, fmt.Errorf("socks5 authentication: %w", err)
		}
		if reply[1] != 0 {
			return 0, errors.New("socks5 authentication: refused")
		}
	}
	return time.Since(start), nil
}

// udpCheck sends n datagrams to a responder and counts the ones that come
// back.
func udpCheck(ctx context.Context, local, to *net.UDPAddr, token []byte, n int) (sent, received int) {
	c, err := net.DialUDP("udp", local, to)
	if err != nil {
		return 0, 0
	}
	defer c.Close()
	head := append([]byte(Magic), token...)
	got := map[uint32]bool{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			m, err := c.Read(buf)
			if err != nil {
				return
			}
			if m == len(head)+4+pad && bytes.Equal(buf[:len(head)], head) {
				got[binary.BigEndian.Uint32(buf[len(head):])] = true
			}
		}
	}()
	msg := make([]byte, len(head)+4+pad)
	copy(msg, head)
	for i := 0; i < n && ctx.Err() == nil; i++ {
		if i > 0 {
			sleep(ctx, UDPSpacing)
		}
		binary.BigEndian.PutUint32(msg[len(head):], uint32(i))
		if _, err := c.Write(msg); err == nil {
			sent++
		}
	}
	c.SetReadDeadline(time.Now().Add(UDPWait))
	<-done
	for seq := range got {
		if int(seq) < sent {
			received++
		}
	}
	return sent, received
}

// pad makes a check datagram about the size of a small packet of traffic.
const pad = 40
