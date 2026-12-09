// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/licensecheck"
)

// policy is the repository's .github/licenses.json.
type policy struct {
	// About says what the policy is for; the check ignores it.
	About string `json:"about"`
	// DenyLicenses are SPDX identifiers; one ending in * matches by prefix.
	DenyLicenses []string `json:"deny_licenses"`
	// AllowLicenses, when not empty, are the only licenses allowed, given
	// the same way: a license neither denied nor listed here fails.
	AllowLicenses []string `json:"allow_licenses"`
	// DenyModules are Go module path prefixes, matched case-insensitively.
	DenyModules []string `json:"deny_modules"`
	// Exceptions are modules (Go module paths, or npm:NAME) reviewed by
	// hand: their files are not recognised, or they offer a choice of
	// licenses and are used under the one named here.
	Exceptions map[string]exception `json:"exceptions"`
}

type exception struct {
	License string `json:"license"`
	Reason  string `json:"reason"`
	// Files are license texts for the notices, relative to the policy
	// file's directory, for a module whose own files hold none.
	Files []string `json:"files"`
}

func (p *policy) denied(id string) bool {
	return matchAny(p.DenyLicenses, id) || len(p.AllowLicenses) > 0 && !matchAny(p.AllowLicenses, id)
}

func matchAny(patterns []string, id string) bool {
	for _, d := range patterns {
		if strings.HasSuffix(d, "*") && strings.HasPrefix(id, strings.TrimSuffix(d, "*")) || id == d {
			return true
		}
	}
	return false
}

// listFlag is a flag that may be given more than once.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

type goModule struct {
	Path    string
	Version string
	Dir     string
	Main    bool
	Replace *goModule
}

type goPackage struct {
	ImportPath string
	Dir        string
	Standard   bool
	Module     *goModule
}

// found is what the scan knows about one module or npm package.
type found struct {
	name, version string
	ids           []string
	files         []string // license and notice files, for the notices
	exception     *exception
	inBinary      bool
}

func runLicenses(args []string) error {
	fs := flag.NewFlagSet("licenses", flag.ExitOnError)
	policyFile := fs.String("policy", ".github/licenses.json", "license policy")
	dir := fs.String("dir", ".", "Go module to scan")
	tags := fs.String("tags", "", "build tags, comma-separated")
	goos := fs.String("goos", "", "comma-separated GOOS values to list packages for (default the host's)")
	bin := fs.String("bin", "./cmd/...", "packages built into the binaries the notices are for, space-separated")
	tests := fs.Bool("test", true, "also check every package of DIR and the dependencies of its tests")
	notices := fs.String("notices", "", "write the third-party notices to this file")
	checkNotices := fs.String("check-notices", "", "fail if this notices file is not current")
	title := fs.String("title", "", "first line of the notices file")
	var npm listFlag
	fs.Var(&npm, "npm", "npm package-lock.json whose production packages are checked (repeatable)")
	fs.Parse(args)

	raw, err := os.ReadFile(*policyFile)
	if err != nil {
		return err
	}
	var pol policy
	if err := json.Unmarshal(raw, &pol); err != nil {
		return fmt.Errorf("%s: %v", *policyFile, err)
	}
	for name, e := range pol.Exceptions {
		for i, file := range e.Files {
			e.Files[i] = filepath.Join(filepath.Dir(*policyFile), filepath.FromSlash(file))
			if _, err := os.Stat(e.Files[i]); err != nil {
				return fmt.Errorf("%s: exception %s: %v", *policyFile, name, err)
			}
		}
	}

	var f failures
	all, err := scanGo(*dir, *tags, *goos, *bin, *tests, &pol, &f)
	if err != nil {
		return err
	}
	for _, lock := range npm {
		pkgs, err := scanNPM(lock, &pol, &f)
		if err != nil {
			return err
		}
		all = append(all, pkgs...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].name < all[j].name })
	for _, m := range all {
		lic := strings.Join(m.ids, ", ")
		if m.exception != nil {
			lic = m.exception.License + " (reviewed: " + m.exception.Reason + ")"
		}
		fmt.Printf("%-60s %-36s %s\n", m.name, m.version, lic)
	}
	if err := f.err("license problems"); err != nil {
		return err
	}

	if *notices != "" || *checkNotices != "" {
		text, err := noticesText(*title, all)
		if err != nil {
			return err
		}
		if *notices != "" {
			if err := os.WriteFile(*notices, text, 0o644); err != nil {
				return err
			}
		}
		if *checkNotices != "" {
			cur, err := os.ReadFile(*checkNotices)
			if err != nil || !bytes.Equal(cur, text) {
				return fmt.Errorf("%s is not current: write it again with this command and -notices %s", *checkNotices, *checkNotices)
			}
		}
	}
	fmt.Printf("%d modules and packages checked: no denied license or module\n", len(all))
	return nil
}

func goList(dir, goos, tags string, args ...string) ([]byte, error) {
	a := append([]string{"list"}, args...)
	if tags != "" {
		a = append(a[:1], append([]string{"-tags", tags}, a[1:]...)...)
	}
	cmd := exec.Command("go", a...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if goos != "" {
		cmd.Env = append(cmd.Env, "GOOS="+goos)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %v\n%s", strings.Join(a, " "), err, stderr.String())
	}
	return out, nil
}

func decodeAll[T any](data []byte) ([]T, error) {
	var out []T
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var v T
		if err := dec.Decode(&v); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
}

func scanGo(dir, tags, goosList, bin string, tests bool, pol *policy, f *failures) ([]*found, error) {
	deniedSeen := map[string]bool{}
	deny := func(m *goModule, where string) {
		for _, p := range []*goModule{m, m.Replace} {
			if p == nil || deniedSeen[p.Path] {
				continue
			}
			for _, d := range pol.DenyModules {
				if strings.HasPrefix(strings.ToLower(p.Path), strings.ToLower(d)) {
					deniedSeen[p.Path] = true
					f.add("module %s is %s; modules under %s are not allowed", p.Path, where, d)
				}
			}
		}
	}
	// The whole build list, where Go can compute it: with -mod=vendor it
	// cannot, and the modules of the packages listed below are checked.
	out, err := goList(dir, "", tags, "-m", "-json", "all")
	if err != nil && !strings.Contains(err.Error(), "using the vendor directory") {
		return nil, err
	} else if err == nil {
		mods, err := decodeAll[goModule](out)
		if err != nil {
			return nil, err
		}
		for i := range mods {
			deny(&mods[i], "in the build list")
		}
	}

	byMod := map[string]*found{}
	dirLicense := map[string][]string{}
	add := func(p goPackage, inBinary bool) {
		if p.Standard || p.Module == nil || p.Module.Main {
			return
		}
		deny(p.Module, "built in")
		if r := p.Module.Replace; r != nil && r.Version == "" {
			return // a directory in this repository or workspace: its own code
		}
		m := p.Module
		modDir := m.Dir
		if i := strings.LastIndex(p.Dir, string(filepath.Separator)+"vendor"+string(filepath.Separator)); modDir == "" && i >= 0 {
			modDir = filepath.Join(p.Dir[:i], "vendor", filepath.FromSlash(m.Path)) // -mod=vendor
		}
		if m.Replace != nil {
			modDir = m.Replace.Dir
			if m.Replace.Version != "" {
				m = m.Replace
			}
		}
		key := m.Path + "@" + m.Version
		fm := byMod[key]
		if fm == nil {
			fm = &found{name: m.Path, version: m.Version}
			if e, ok := pol.Exceptions[m.Path]; ok {
				fm.exception = &e
			}
			byMod[key] = fm
		}
		fm.inBinary = fm.inBinary || inBinary
		files := licenseFiles(p.Dir, modDir, dirLicense)
		fm.files = union(fm.files, files)
	}
	goosValues := strings.Split(goosList, ",")
	for _, goos := range goosValues {
		if tests {
			out, err := goList(dir, goos, tags, "-deps", "-test", "-json=ImportPath,Dir,Standard,Module", "./...")
			if err != nil {
				return nil, err
			}
			pkgs, err := decodeAll[goPackage](out)
			if err != nil {
				return nil, err
			}
			for _, p := range pkgs {
				add(p, false)
			}
		}
		out, err := goList(dir, goos, tags, append([]string{"-deps", "-json=ImportPath,Dir,Standard,Module"}, strings.Fields(bin)...)...)
		if err != nil {
			return nil, err
		}
		pkgs, err := decodeAll[goPackage](out)
		if err != nil {
			return nil, err
		}
		for _, p := range pkgs {
			add(p, true)
		}
	}

	var res []*found
	for _, m := range byMod {
		var ids []string
		for _, file := range m.files {
			if isNotice(file) {
				continue
			}
			ids = union(ids, classify(file))
		}
		m.ids = ids
		res = append(res, m)
		judge(m, pol, f)
	}
	return res, nil
}

// judge records a failure for a module whose licenses the policy denies or
// that has none recognised, unless it is a reviewed exception.
func judge(m *found, pol *policy, f *failures) {
	if m.exception != nil {
		if pol.denied(m.exception.License) {
			f.add("%s %s: the exception names %s, which the policy denies", m.name, m.version, m.exception.License)
		}
		return
	}
	if len(m.ids) == 0 {
		f.add("%s %s: no license recognised (files: %s); review it and add an exception", m.name, m.version, strings.Join(base(m.files), ", "))
		return
	}
	for _, id := range m.ids {
		if pol.denied(id) {
			f.add("%s %s: %s is not allowed", m.name, m.version, id)
		}
	}
}

// licenseFiles returns the license and notice files nearest to a package:
// those in its directory, or else in the nearest directory above it up to
// the module's root.
func licenseFiles(pkgDir, modDir string, cache map[string][]string) []string {
	for d := pkgDir; ; d = filepath.Dir(d) {
		if files, ok := cache[d]; ok {
			return files
		}
		entries, _ := os.ReadDir(d)
		var files []string
		for _, e := range entries {
			if !e.IsDir() && isLicenseName(e.Name()) {
				files = append(files, filepath.Join(d, e.Name()))
			}
		}
		if hasLicense(files) || d == modDir || !strings.HasPrefix(d, modDir) || filepath.Dir(d) == d {
			cache[d] = files
			return files
		}
	}
}

func isLicenseName(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"license", "licence", "copying", "unlicense", "notice"} {
		if strings.HasPrefix(n, p) {
			return !strings.HasSuffix(n, ".go")
		}
	}
	return false
}

func isNotice(path string) bool {
	return strings.HasPrefix(strings.ToLower(filepath.Base(path)), "notice")
}

func hasLicense(files []string) bool {
	for _, f := range files {
		if !isNotice(f) {
			return true
		}
	}
	return false
}

var classified = map[string][]string{}

func classify(path string) []string {
	if ids, ok := classified[path]; ok {
		return ids
	}
	raw, err := os.ReadFile(path)
	var ids []string
	if err == nil {
		for _, m := range licensecheck.Scan(raw).Match {
			ids = union(ids, []string{m.ID})
		}
	}
	classified[path] = ids
	return ids
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func base(paths []string) []string {
	var out []string
	for _, p := range paths {
		out = append(out, filepath.Base(p))
	}
	return out
}

type npmLock struct {
	LockfileVersion int                   `json:"lockfileVersion"`
	Packages        map[string]npmPackage `json:"packages"`
}

type npmPackage struct {
	Version string `json:"version"`
	License any    `json:"license"`
	Dev     bool   `json:"dev"`
}

// scanNPM checks every package a lockfile installs outside the development
// dependencies, by the license its lockfile entry declares.
func scanNPM(lockPath string, pol *policy, f *failures) ([]*found, error) {
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, err
	}
	var lock npmLock
	if err := json.Unmarshal(raw, &lock); err != nil {
		return nil, fmt.Errorf("%s: %v", lockPath, err)
	}
	if lock.LockfileVersion < 2 {
		return nil, fmt.Errorf("%s: lockfileVersion %d; npm 7 or later writes 2 or 3", lockPath, lock.LockfileVersion)
	}
	root := filepath.Dir(lockPath)
	var res []*found
	for key, p := range lock.Packages {
		if key == "" || p.Dev {
			continue
		}
		name := key[strings.LastIndex(key, "node_modules/")+len("node_modules/"):]
		m := &found{name: "npm:" + name, version: p.Version, inBinary: true}
		if e, ok := pol.Exceptions[m.name]; ok {
			m.exception = &e
		}
		expr, _ := p.License.(string)
		if expr != "" {
			m.ids = []string{expr}
		}
		// The texts, for the notices, when the packages are installed.
		if entries, err := os.ReadDir(filepath.Join(root, key)); err == nil {
			for _, e := range entries {
				if !e.IsDir() && isLicenseName(e.Name()) {
					m.files = append(m.files, filepath.Join(root, key, e.Name()))
				}
			}
			sort.Strings(m.files)
		}
		res = append(res, m)
		if m.exception != nil {
			judge(m, pol, f)
			continue
		}
		ok, err := spdxAllowed(expr, pol)
		switch {
		case expr == "":
			f.add("%s %s: its lockfile entry declares no license; review it and add an exception", m.name, m.version)
		case err != nil:
			f.add("%s %s: license %q: %v; review it and add an exception", m.name, m.version, expr, err)
		case !ok:
			f.add("%s %s: %s is not allowed", m.name, m.version, expr)
		}
	}
	return res, nil
}

// spdxAllowed evaluates an SPDX license expression: OR is a choice, so one
// allowed side is enough; AND needs both sides.
func spdxAllowed(expr string, pol *policy) (bool, error) {
	toks := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(expr))
	pos := 0
	var parseOr, parseAnd, parseAtom func() (bool, error)
	parseAtom = func() (bool, error) {
		if pos >= len(toks) {
			return false, errors.New("unexpected end")
		}
		t := toks[pos]
		pos++
		if t == "(" {
			v, err := parseOr()
			if err != nil {
				return false, err
			}
			if pos >= len(toks) || toks[pos] != ")" {
				return false, errors.New("missing )")
			}
			pos++
			return v, nil
		}
		if t == ")" || t == "AND" || t == "OR" || t == "WITH" {
			return false, fmt.Errorf("unexpected %s", t)
		}
		if strings.HasPrefix(t, "LicenseRef-") || t == "SEE" || t == "UNLICENSED" {
			return false, errors.New("not an SPDX license")
		}
		if pos < len(toks) && toks[pos] == "WITH" {
			pos += 2 // an exception only grants more
		}
		return !pol.denied(strings.TrimSuffix(t, "+")), nil
	}
	parseAnd = func() (bool, error) {
		v, err := parseAtom()
		for err == nil && pos < len(toks) && toks[pos] == "AND" {
			pos++
			var w bool
			w, err = parseAtom()
			v = v && w
		}
		return v, err
	}
	parseOr = func() (bool, error) {
		v, err := parseAnd()
		for err == nil && pos < len(toks) && toks[pos] == "OR" {
			pos++
			var w bool
			w, err = parseAnd()
			v = v || w
		}
		return v, err
	}
	v, err := parseOr()
	if err == nil && pos != len(toks) {
		err = fmt.Errorf("unexpected %s", toks[pos])
	}
	return v, err
}

// noticesText is the third-party notices file: the license and notice
// texts of each module built into the binaries and of each npm package.
func noticesText(title string, all []*found) ([]byte, error) {
	var b bytes.Buffer
	if title != "" {
		fmt.Fprintf(&b, "%s\n\n", title)
	}
	b.WriteString("The programs this file comes with are built with the following\n" +
		"open-source software, each under the license whose text follows its\n" +
		"name. The license check in CI writes this file (cichecks licenses\n" +
		"-notices, in .github/tools) and fails when it is not current.\n")
	rule := strings.Repeat("=", 72)
	seen := map[string]string{} // text → where it was first written
	for _, m := range all {
		if !m.inBinary {
			continue
		}
		files := m.files
		if m.exception != nil {
			files = union(files, m.exception.Files)
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("%s %s: no license text to include; for npm packages, run npm ci first; a package that ships none needs an exception with files", m.name, m.version)
		}
		lic := strings.Join(m.ids, ", ")
		if m.exception != nil {
			lic = m.exception.License
		}
		fmt.Fprintf(&b, "\n%s\n%s %s\nLicense: %s\n%s\n", rule, strings.TrimPrefix(m.name, "npm:"), m.version, lic, rule)
		for _, file := range files {
			raw, err := os.ReadFile(file)
			if err != nil {
				return nil, err
			}
			text := strings.TrimRight(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
			name := filepath.Base(file)
			if first, ok := seen[text]; ok {
				fmt.Fprintf(&b, "\n--- %s\n\nThe same text as %s above.\n", name, first)
				continue
			}
			seen[text] = strings.TrimPrefix(m.name, "npm:") + " " + name
			fmt.Fprintf(&b, "\n--- %s\n\n%s\n", name, text)
		}
	}
	return b.Bytes(), nil
}
