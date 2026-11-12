// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// IfInet6 is the kernel's list of the Host's IPv6 addresses.
var IfInet6 = "/proc/net/if_inet6"

// Address flags in IfInet6 (IFA_F_*).
const (
	ifaTemporary  = 0x01
	ifaDADFailed  = 0x08
	ifaDeprecated = 0x20
	ifaTentative  = 0x40
	ifaPermanent  = 0x80
)

// StableIPv6 is the Host's stable global IPv6 address and its prefix: the
// address its IPv6 entries listen on, its IPv6 links leave from and other
// Hosts allow. Link-local, unique local, temporary (privacy), deprecated,
// tentative and failed addresses don't count. A statically configured
// address comes first, then the lowest.
func StableIPv6() (netip.Prefix, error) {
	f, err := os.Open(IfInet6)
	if errors.Is(err, os.ErrNotExist) {
		return netip.Prefix{}, errors.New("IPv6 is turned off on this Host")
	}
	if err != nil {
		return netip.Prefix{}, err
	}
	defer f.Close()
	return stableIPv6(f)
}

func stableIPv6(r io.Reader) (netip.Prefix, error) {
	type cand struct {
		p         netip.Prefix
		permanent bool
	}
	var cs []cand
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || len(f[0]) != 32 {
			continue
		}
		var b [16]byte
		ok := true
		for i := range b {
			v, err := strconv.ParseUint(f[0][2*i:2*i+2], 16, 8)
			if err != nil {
				ok = false
				break
			}
			b[i] = byte(v)
		}
		bits, err1 := strconv.ParseUint(f[2], 16, 8)
		scope, err2 := strconv.ParseUint(f[3], 16, 8)
		flags, err3 := strconv.ParseUint(f[4], 16, 16)
		if !ok || err1 != nil || err2 != nil || err3 != nil || bits > 128 {
			continue
		}
		a := netip.AddrFrom16(b)
		if scope != 0 || !a.IsGlobalUnicast() || a.IsPrivate() || a.Is4In6() ||
			flags&(ifaTemporary|ifaDADFailed|ifaDeprecated|ifaTentative) != 0 {
			continue
		}
		cs = append(cs, cand{netip.PrefixFrom(a, int(bits)), flags&ifaPermanent != 0})
	}
	if err := sc.Err(); err != nil {
		return netip.Prefix{}, err
	}
	if len(cs) == 0 {
		return netip.Prefix{}, errors.New("the Host has no stable global IPv6 address")
	}
	slices.SortFunc(cs, func(x, y cand) int {
		if x.permanent != y.permanent {
			if x.permanent {
				return -1
			}
			return 1
		}
		return x.p.Addr().Compare(y.p.Addr())
	})
	return cs[0].p, nil
}

// PadSize is the size of the padded echo answer that shows large IPv6
// packets get through.
const PadSize = 64 << 10

// PadTimeout is how long the padded answer may take.
var PadTimeout = 15 * time.Second

// ipv6Network is what IPv6Outbound dials; tests without IPv6 use tcp4.
var ipv6Network = "tcp6"

// IPv6Outbound fetches the echo endpoint over IPv6 from the stable
// address, as the Host's IPv6 links dial, and checks the endpoint saw that
// address: the next Host allows only it. Then it fetches an answer padded
// to 64 KiB: where ICMPv6 Packet Too Big is filtered, large packets stall
// and so would a link's. An echo endpoint that doesn't pad is left at that.
func IPv6Outbound(ctx context.Context, echoURL string, ca *x509.Certificate, stable netip.Addr) Reach {
	if !stable.IsValid() {
		return Reach{Err: errors.New("the Host has no stable global IPv6 address")}
	}
	d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: stable.AsSlice()}}
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		return d.DialContext(ctx, ipv6Network, addr)
	}
	ip, err := fetchEcho(ctx, dial, echoURL, ca)
	if err != nil {
		if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL) {
			return Reach{Err: fmt.Errorf("no IPv6 route from %s to the echo endpoint: %w", stable, err)}
		}
		return Reach{Err: fmt.Errorf("the echo endpoint over IPv6: %w", err), Inconclusive: true}
	}
	if seen, err := netip.ParseAddr(ip); err != nil || seen != stable {
		return Reach{Value: ip, Err: fmt.Errorf("the echo endpoint saw %s, not the Host's address %s: something on the way rewrites it", ip, stable)}
	}
	padded, err := padURL(echoURL)
	if err != nil {
		return Reach{Value: ip}
	}
	if err := fetchPadded(ctx, dial, padded, ca); err != nil {
		return Reach{Value: ip, Err: fmt.Errorf("a %d KiB answer over IPv6 didn't arrive (%w): large packets stall, as when ICMPv6 Packet Too Big is filtered", PadSize>>10, err)}
	}
	return Reach{Value: ip}
}

func padURL(echoURL string) (string, error) {
	u, err := url.Parse(echoURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("pad", strconv.Itoa(PadSize))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// fetchPadded reads a padded echo answer to its end. An endpoint that
// doesn't pad sends a short one, which is fine.
func fetchPadded(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), echoURL string, ca *x509.Certificate) error {
	u, err := url.Parse(echoURL)
	if err != nil {
		return err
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
	ctx, cancel := context.WithTimeout(ctx, PadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, echoURL, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("echo endpoint returned %d", resp.StatusCode)
	}
	var e struct {
		IP  string `json:"ip"`
		Pad string `json:"pad"`
	}
	return json.NewDecoder(io.LimitReader(resp.Body, PadSize+4096)).Decode(&e)
}
