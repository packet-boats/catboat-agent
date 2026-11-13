// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package diagnose

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Redacted replaces what is taken out.
const Redacted = "[REDACTED]"

// Redactor takes secrets out of everything written, by known formats:
//
//   - values the caller knows are secret, and their base64 forms;
//   - values of keys that name a secret: password, passwd, token, secret,
//     key, authorization, cookie, subscription;
//   - what follows "Bearer";
//   - from URLs, user information, the query and the fragment, and path
//     segments that look like tokens;
//   - long strings that look like tokens;
//   - names the caller gave an ID for, such as a subscriber's name and
//     email address, replaced with it, and other email addresses, replaced
//     with [EMAIL];
//   - IP addresses, replaced with [IP-1], [IP-2] and so on, the same
//     number for the same address throughout the file, unless ShowIPs.
//     Loopback and unspecified addresses are kept.
type Redactor struct {
	ShowIPs bool

	secrets []string
	names   []replacement
	mu      sync.Mutex
	ips     map[netip.Addr]int
}

type replacement struct{ from, to string }

// NewRedactor returns a Redactor that also removes each of secrets.
// Secrets shorter than 6 characters are ignored: they would match
// ordinary text.
func NewRedactor(showIPs bool, secrets []string) *Redactor {
	r := &Redactor{ShowIPs: showIPs, ips: map[netip.Addr]int{}}
	r.AddSecrets(secrets...)
	return r
}

// AddSecrets adds values that are never written, nor their base64 forms.
func (r *Redactor) AddSecrets(secrets ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range secrets {
		if len(s) < 6 {
			continue
		}
		r.secrets = append(r.secrets, s)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			r.secrets = append(r.secrets, enc.EncodeToString([]byte(s)))
		}
	}
	slices.SortFunc(r.secrets, func(a, b string) int { return len(b) - len(a) })
	r.secrets = slices.Compact(r.secrets)
}

// AddNames adds names to write as something else, such as a subscriber's
// name or email address as its ID. A name is replaced where it stands as a
// word of its own, not inside a longer one; names shorter than 3
// characters are ignored.
func (r *Redactor) AddNames(names map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for from, to := range names {
		if len([]rune(from)) >= 3 {
			r.names = append(r.names, replacement{from, to})
		}
	}
	slices.SortFunc(r.names, func(a, b replacement) int {
		if len(a.from) != len(b.from) {
			return len(b.from) - len(a.from)
		}
		return strings.Compare(a.from, b.from)
	})
}

// replaceWord replaces from in s where it is not part of a longer word.
func replaceWord(s, from, to string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, from)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		end := i + len(from)
		if wordAt(s, i-1) || wordAt(s, end) {
			b.WriteString(s[:i+1])
			s = s[i+1:]
			continue
		}
		b.WriteString(s[:i])
		b.WriteString(to)
		s = s[end:]
	}
}

// wordAt reports whether s has an ASCII letter, digit or underscore at
// byte i. Other scripts don't separate words with spaces, so a name in
// them is replaced wherever it stands.
func wordAt(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// SensitiveKey reports whether a key names a secret.
func SensitiveKey(k string) bool { return sensitiveKey.MatchString(k) }

var (
	sensitiveKey = regexp.MustCompile(`(?i)password|passwd|token|secret|key|authorization|cookie|subscription|psk|credential`)
	// key=value, key: value and "key": "value" in text.
	keyValue = regexp.MustCompile(`(?i)([A-Za-z0-9_.\-]*(?:password|passwd|token|secret|key|authorization|cookie|subscription|psk|credential)[A-Za-z0-9_.\-]*"?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&"'}\]]+)`)
	bearer   = regexp.MustCompile(`(?i)(bearer\s+)[^\s"',;]+`)
	urlRE    = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*://[^\s"'<>\x60]+`)
	tokenRE  = regexp.MustCompile(`[A-Za-z0-9+/_\-]{24,}={0,2}`)
	uuidRE   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexRE    = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64}|[0-9A-F]{40}|[0-9A-F]{64})$`)
	emailRE  = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`)
	ipv4RE   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6RE   = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4})(?:%[0-9a-z.\-]+)?`)
)

// String redacts text, such as a log line.
func (r *Redactor) String(s string) string {
	r.mu.Lock()
	secrets, names := r.secrets, r.names
	r.mu.Unlock()
	for _, sec := range secrets {
		s = strings.ReplaceAll(s, sec, Redacted)
	}
	for _, n := range names {
		s = replaceWord(s, n.from, n.to)
	}
	s = urlRE.ReplaceAllStringFunc(s, redactURL)
	s = emailRE.ReplaceAllString(s, "[EMAIL]")
	s = bearer.ReplaceAllString(s, "${1}"+Redacted)
	s = keyValue.ReplaceAllStringFunc(s, func(m string) string {
		sub := keyValue.FindStringSubmatch(m)
		if strings.HasPrefix(strings.Trim(sub[2], `"'`), "[REDACTED") {
			return m
		}
		return sub[1] + Redacted
	})
	s = tokenRE.ReplaceAllStringFunc(s, func(m string) string {
		if tokenLike(m) {
			return Redacted
		}
		return m
	})
	if !r.ShowIPs {
		s = ipv4RE.ReplaceAllStringFunc(s, r.ip)
		s = ipv6RE.ReplaceAllStringFunc(s, r.ip)
	}
	return s
}

// tokenLike is how keys and tokens look: letters and digits mixed, with
// the character class (lower case, upper case, digit, other) changing at a
// third of the characters or more, as in random base64 or hex (about two
// thirds and a half). Words, paths and names change far less often. UUIDs
// and hex digests are kept.
func tokenLike(s string) bool {
	if uuidRE.MatchString(s) || hexRE.MatchString(s) {
		return false
	}
	class := func(c rune) int {
		switch {
		case c >= 'a' && c <= 'z':
			return 0
		case c >= 'A' && c <= 'Z':
			return 1
		case c >= '0' && c <= '9':
			return 2
		}
		return 3
	}
	var letter, digit bool
	changes, prev := 0, -1
	for _, c := range s {
		k := class(c)
		letter = letter || k < 2
		digit = digit || k == 2
		if prev >= 0 && k != prev {
			changes++
		}
		prev = k
	}
	return letter && digit && changes*3 >= len(s)
}

func redactURL(m string) string {
	trail := ""
	for len(m) > 0 && strings.ContainsRune(".,;:)", rune(m[len(m)-1])) {
		trail, m = m[len(m)-1:]+trail, m[:len(m)-1]
	}
	u, err := url.Parse(m)
	if err != nil || u.Host == "" {
		return "[URL " + Redacted + "]" + trail
	}
	u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
	segs := strings.Split(u.EscapedPath(), "/")
	for i, seg := range segs {
		if len(seg) >= 16 && tokenLike(seg) {
			segs[i] = Redacted
		}
	}
	out := u.Scheme + "://" + u.Host + strings.Join(segs, "/")
	return out + trail
}

func (r *Redactor) ip(m string) string {
	a, err := netip.ParseAddr(m)
	if err != nil {
		return m
	}
	if a.IsLoopback() || a.IsUnspecified() {
		return m
	}
	a = a.WithZone("")
	r.mu.Lock()
	defer r.mu.Unlock()
	n, ok := r.ips[a]
	if !ok {
		n = len(r.ips) + 1
		r.ips[a] = n
	}
	return fmt.Sprintf("[IP-%d]", n)
}

// Value redacts a value that encodes as JSON: strings as String does, and
// the value of every key that names a secret, unless it is a number or a
// boolean. It returns the redacted value in generic form.
func (r *Redactor) Value(v any) any {
	if v == nil {
		return nil
	}
	if s, ok := v.(string); ok {
		return r.String(s)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return Redacted
	}
	var g any
	if json.Unmarshal(b, &g) != nil {
		return Redacted
	}
	return r.walk(g)
}

func (r *Redactor) walk(v any) any {
	switch t := v.(type) {
	case string:
		return r.String(t)
	case []any:
		for i := range t {
			t[i] = r.walk(t[i])
		}
		return t
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			nk := r.String(k)
			switch x.(type) {
			case bool, float64, nil:
				out[nk] = x
				continue
			}
			if SensitiveKey(k) {
				out[nk] = Redacted
				continue
			}
			out[nk] = r.walk(x)
		}
		return out
	}
	return v
}
