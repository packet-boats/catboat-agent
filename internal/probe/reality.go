// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// RealityTarget is a site a VLESS + REALITY entry would pose as: the TLS
// server name it presents and the address its handshakes go to.
type RealityTarget struct {
	ServerName string
	Address    string // host:port
	// UnrelatedNames are other sites' server names. A site whose
	// addresses also serve one of them, with a valid certificate, shares
	// its addresses: an entry posing as it would let anyone reach that
	// other site through the entry.
	UnrelatedNames []string
}

// RealityResult is the outcome of checking one site. Each field is nil
// when the property holds.
type RealityResult struct {
	// Addresses are the addresses that accepted TCP, in the order dialed.
	Addresses []string
	// TCPConnect fails when no address accepted TCP.
	TCPConnect  error
	TLS13       error
	X25519      error
	H2          error
	Certificate error
	// SharedAddress fails with SharedNames, the unrelated names that got a
	// valid certificate from one of the addresses.
	SharedAddress error
	SharedNames   []string
	// Handshake is the fastest of three TCP and TLS handshakes with the
	// first address, as the entry makes them.
	Handshake      time.Duration
	HandshakeError error
}

// OK reports whether the site is fit to pose as.
func (r RealityResult) OK() bool {
	return r.TCPConnect == nil && r.TLS13 == nil && r.X25519 == nil && r.H2 == nil && r.Certificate == nil &&
		r.SharedAddress == nil && r.HandshakeError == nil
}

// RealityDialTimeout bounds each connection of a check.
var RealityDialTimeout = 5 * time.Second

// maxRealityAddresses is how many of a name's addresses are checked.
const maxRealityAddresses = 4

var errNotReached = errors.New("not checked: the site was not reached")

// Reality checks a site for a VLESS + REALITY entry from this Host: every
// address the name resolves to that accepts TCP must complete a TLS 1.3
// handshake with X25519, select HTTP/2 and present a certificate for the
// server name that chains to a root this Host trusts; and none of the
// unrelated names may get a valid certificate from those addresses. The
// entry dials from source when it is set, so the check does too, and then
// only addresses of source's family are dialed. roots nil means the
// system's roots.
func Reality(ctx context.Context, t RealityTarget, source string, roots *x509.CertPool) RealityResult {
	var r RealityResult
	host, port, err := net.SplitHostPort(t.Address)
	if err != nil {
		r.TCPConnect = fmt.Errorf("address %q: %w", t.Address, err)
		r.notReached()
		return r
	}
	d := net.Dialer{Timeout: RealityDialTimeout}
	var src net.IP
	if source != "" {
		if src = net.ParseIP(source); src != nil {
			d.LocalAddr = &net.TCPAddr{IP: src}
		}
	}
	addrs, err := resolve(ctx, host, src)
	if err != nil {
		r.TCPConnect = err
		r.notReached()
		return r
	}
	for _, a := range addrs {
		r.Addresses = append(r.Addresses, net.JoinHostPort(a, port))
	}

	// Each address: one handshake that accepts anything, to learn what the
	// site offers, then one that allows only TLS 1.3 with X25519, as the
	// entry's own handshakes with the site do.
	type addrResult struct {
		connect, tls13, x25519, h2, cert error
		strict                           time.Duration
	}
	res := make([]addrResult, len(r.Addresses))
	var wg sync.WaitGroup
	for i, a := range r.Addresses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ar := &res[i]
			st, err := handshake(ctx, &d, a, &tls.Config{ServerName: t.ServerName, InsecureSkipVerify: true,
				NextProtos: []string{"h2", "http/1.1"}})
			if err != nil {
				var oe *net.OpError
				if errors.As(err, &oe) && oe.Op == "dial" {
					ar.connect = fmt.Errorf("%s: %w", a, err)
				} else {
					ar.tls13 = fmt.Errorf("%s: TLS handshake failed: %w", a, err)
				}
				return
			}
			if st.Version != tls.VersionTLS13 {
				ar.tls13 = fmt.Errorf("%s negotiates %s, not TLS 1.3", a, tls.VersionName(st.Version))
			}
			if st.NegotiatedProtocol != "h2" {
				p := st.NegotiatedProtocol
				if p == "" {
					p = "no protocol"
				}
				ar.h2 = fmt.Errorf("%s selects %s over ALPN, not h2", a, p)
			}
			ar.cert = verify(st, t.ServerName, roots, a)
			if ar.tls13 != nil {
				ar.x25519 = fmt.Errorf("%s: not checked without TLS 1.3", a)
				return
			}
			start := time.Now()
			_, err = handshake(ctx, &d, a, strictConfig(t.ServerName))
			if err != nil {
				ar.x25519 = fmt.Errorf("%s: a TLS 1.3 handshake offering only X25519 failed: %w", a, err)
				return
			}
			ar.strict = time.Since(start)
		}()
	}
	wg.Wait()
	// An address that does not accept TCP, such as an IPv6 one on a Host
	// without IPv6, is left out as long as another one does: the engine
	// tries the next address. The other properties hold on every address
	// that does.
	var reached []string
	first := -1
	for i, ar := range res {
		if ar.connect != nil {
			r.TCPConnect = firstErr(r.TCPConnect, ar.connect)
			continue
		}
		reached = append(reached, r.Addresses[i])
		r.TLS13 = firstErr(r.TLS13, ar.tls13)
		r.X25519 = firstErr(r.X25519, ar.x25519)
		r.H2 = firstErr(r.H2, ar.h2)
		r.Certificate = firstErr(r.Certificate, ar.cert)
		if first < 0 && ar.strict > 0 {
			first = i
		}
	}
	if len(reached) == 0 {
		r.notReached()
		return r
	}
	var fastest string
	if first >= 0 {
		fastest = r.Addresses[first]
	}
	r.TCPConnect, r.Addresses = nil, reached

	// Latency: the fastest of three strict handshakes with the first
	// address that completed one.
	if first >= 0 {
		r.Handshake = res[first].strict
		for i := 0; i < 2; i++ {
			start := time.Now()
			if _, err := handshake(ctx, &d, fastest, strictConfig(t.ServerName)); err == nil {
				r.Handshake = min(r.Handshake, time.Since(start))
			}
		}
	} else {
		r.HandshakeError = errors.New("no TLS 1.3 handshake with X25519 completed")
	}

	r.SharedNames, r.SharedAddress = shared(ctx, &d, r.Addresses, t, roots)
	return r
}

func (r *RealityResult) notReached() {
	r.TLS13, r.X25519, r.H2, r.Certificate, r.SharedAddress, r.HandshakeError =
		errNotReached, errNotReached, errNotReached, errNotReached, errNotReached, errNotReached
}

// firstErr keeps the first error.
func firstErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

func strictConfig(name string) *tls.Config {
	return &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519}, NextProtos: []string{"h2", "http/1.1"}}
}

// resolve returns up to maxRealityAddresses addresses of host, IPv4 first.
// With a source address, only addresses of its family.
func resolve(ctx context.Context, host string, src net.IP) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, RealityDialTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	var v4, v6 []string
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			v4 = append(v4, ip.IP.String())
		} else {
			v6 = append(v6, ip.IP.String())
		}
	}
	out := v4
	switch {
	case src != nil && src.To4() != nil:
	case src != nil:
		out = v6
	default:
		out = append(v4, v6...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no address this Host can dial", host)
	}
	return out[:min(len(out), maxRealityAddresses)], nil
}

func handshake(ctx context.Context, d *net.Dialer, addr string, cfg *tls.Config) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, RealityDialTimeout)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()
	tc := tls.Client(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return tc.ConnectionState(), nil
}

// verify checks the site's certificate for name against roots.
func verify(st tls.ConnectionState, name string, roots *x509.CertPool, addr string) error {
	if len(st.PeerCertificates) == 0 {
		return fmt.Errorf("%s sent no certificate", addr)
	}
	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err := st.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: inter})
	if err != nil {
		return fmt.Errorf("%s: %w", addr, err)
	}
	return nil
}

// shared tries each unrelated name on each address and returns the names
// that got a certificate valid for them. Names of the site's own
// registrable domain are skipped: they are the same site.
func shared(ctx context.Context, d *net.Dialer, addrs []string, t RealityTarget, roots *x509.CertPool) ([]string, error) {
	own := registrable(t.ServerName)
	var names []string
	for _, n := range t.UnrelatedNames {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if n == "" || registrable(n) == own || slices.Contains(names, n) {
			continue
		}
		names = append(names, n)
	}
	var mu sync.Mutex
	var found []string
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, n := range names {
		for _, a := range addrs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				st, err := handshake(ctx, d, a, &tls.Config{ServerName: n, InsecureSkipVerify: true})
				if err != nil || verify(st, n, roots, a) != nil {
					return
				}
				mu.Lock()
				if !slices.Contains(found, n) {
					found = append(found, n)
				}
				mu.Unlock()
			}()
		}
	}
	wg.Wait()
	if len(found) == 0 {
		return nil, nil
	}
	slices.Sort(found)
	return found, fmt.Errorf("the site's addresses also serve %s with a valid certificate, so they are shared with other sites", strings.Join(found, ", "))
}

// registrable is a name's registrable domain, such as example.co.uk for
// www.example.co.uk, or the name itself when it has none.
func registrable(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if d, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return d
	}
	return name
}
