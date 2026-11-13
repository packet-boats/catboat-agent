// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package diag is what catboat-agent diagnose looks at: the
// Agent's state directory, the engine and the system, read only. It does
// not use the Agent's control connection and changes nothing; it opens a
// network connection only with --network, to check DNS, TCP and TLS to the
// control plane. The file is written by package diagnose, redacted.
package diag

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/diagnose"
	"github.com/packet-boats/catboat-agent/internal/auditlog"
	"github.com/packet-boats/catboat-agent/internal/clockskew"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
	"github.com/packet-boats/catboat-agent/internal/facts"
	"github.com/packet-boats/catboat-agent/internal/identity"
	"github.com/packet-boats/catboat-agent/internal/state"
	"github.com/packet-boats/catboat-agent/internal/sysstat"
	"github.com/packet-boats/catboat-agent/internal/virt"
)

// Options say where to look.
type Options struct {
	StateDir     string
	Version      string   // the Agent's
	Capabilities []string // the Agent's
	// Network enables the checks that connect to the control plane.
	Network bool
	// Proc is where procfs is mounted; empty is /proc. Tests set it.
	Proc string
	// Logs returns the Agent's last n log lines; nil reads the journal
	// under systemd and /var/log/catboat-agent.log elsewhere.
	Logs func(ctx context.Context, n int) ([]string, error)
}

const (
	logLines        = 500
	scopeState      = "the Agent's state directory"
	scopeHost       = "this Host"
	scopeEngine     = "the engine on this Host"
	scopeNetwork    = "from this Host to the control plane"
	notKeptOnHost   = "not_kept_on_host"
	notThisRelease  = "not_in_this_release"
	noNetworkFlag   = "network_checks_off"
	OpenRCLog       = "/var/log/catboat-agent.log"
	AuditActionDiag = "agent.diagnose"
)

func (o Options) path(elem ...string) string {
	return filepath.Join(append([]string{o.StateDir}, elem...)...)
}

func (o Options) proc(elem ...string) string {
	root := o.Proc
	if root == "" {
		root = "/proc"
	}
	return filepath.Join(append([]string{root}, elem...)...)
}

// Checks are the Agent's checks, in the order the file lists them.
func Checks(o Options) []diagnose.Check {
	cs := []diagnose.Check{
		{Name: "versions", Scope: scopeHost, Run: o.versions},
		{Name: "enrollment", Scope: scopeState, Run: o.enrollment},
		{Name: "configuration", Scope: scopeState, Run: o.configuration},
		{Name: "deployment_events", Scope: scopeState, Run: func(context.Context) diagnose.Outcome {
			return diagnose.Outcome{Status: diagnose.Unsupported, Code: notKeptOnHost,
				Detail: "the control plane keeps deployment events: see the Host's page or catboatctl hosts get"}
		}},
		{Name: "agent_upgrades", Scope: scopeState, Run: o.upgrades},
		{Name: "host", Scope: scopeHost, Run: o.host},
		{Name: "clock", Scope: scopeHost, Run: o.clock},
		{Name: "virtualization", Scope: scopeHost, Run: o.virtualization},
		{Name: "latency_responder", Scope: scopeHost, Run: o.latency},
		{Name: "kernel_forwarding", Scope: scopeHost, Run: func(context.Context) diagnose.Outcome {
			return diagnose.Outcome{Status: diagnose.Unsupported, Code: notThisRelease, Detail: "kernel port forwarding comes in a later release"}
		}},
		{Name: "queues", Scope: scopeState, Run: o.queues},
		{Name: "engine_process", Scope: scopeEngine, Run: o.engineProcess},
		{Name: "engine_check", Scope: scopeEngine, Run: o.engineCheck},
		{Name: "resources", Scope: scopeHost, Run: o.resources},
		{Name: "ports", Scope: scopeHost, Run: o.ports},
	}
	for _, n := range []struct {
		name string
		run  func(context.Context) diagnose.Outcome
	}{{"control_plane_dns", o.dns}, {"control_plane_tcp", o.tcp}, {"control_plane_tls", o.tls}} {
		run := n.run
		if !o.Network {
			run = func(context.Context) diagnose.Outcome {
				return diagnose.Outcome{Status: diagnose.Skipped, Code: noNetworkFlag, Detail: "run with --network to check"}
			}
		}
		cs = append(cs, diagnose.Check{Name: n.name, Scope: scopeNetwork, Run: run})
	}
	return append(cs, diagnose.Check{Name: "agent_log", Scope: scopeHost, Run: o.agentLog})
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (o Options) versions(context.Context) diagnose.Outcome {
	d := map[string]any{"agent_version": o.Version, "protocol_version": agentv1.ProtocolVersion_PROTOCOL_VERSION_1.String(),
		"agent_capabilities": o.Capabilities}
	if exe, err := os.Executable(); err == nil {
		if sum, err := fileSHA256(exe); err == nil {
			d["agent_binary_sha256"] = sum
		}
	}
	var engines []map[string]any
	root := o.path("engines")
	names, _ := os.ReadDir(root)
	for _, n := range names {
		vers, _ := os.ReadDir(filepath.Join(root, n.Name()))
		for _, v := range vers {
			if !v.IsDir() {
				continue
			}
			e := map[string]any{"engine": n.Name(), "version": v.Name()}
			if b, err := os.ReadFile(filepath.Join(root, n.Name(), v.Name(), "binary.sha256")); err == nil {
				e["binary_sha256"] = strings.TrimSpace(string(b))
			}
			engines = append(engines, e)
		}
	}
	d["engines_installed"] = engines
	if b, err := os.ReadFile(o.path("revoked.json")); err == nil {
		var rv []any
		if json.Unmarshal(b, &rv) == nil {
			d["revoked_builds"] = len(rv)
		}
	}
	return diagnose.OK(d)
}

func (o Options) enrollment(context.Context) diagnose.Outcome {
	dir := &state.Dir{Path: o.StateDir}
	e, err := dir.LoadEnrollment()
	if err != nil {
		return diagnose.Fail("not_enrolled", err)
	}
	d := map[string]any{"host_id": e.HostID, "agent_id": e.AgentID, "server": e.Server, "server_name": e.ServerName}
	if c, err := dir.LoadController(); err == nil {
		d["endpoints"], d["controller_generation"], d["controller_term"] = c.Endpoints, c.Generation, c.Term
	}
	ids := identity.Store{Dir: o.StateDir}
	cert, err := ids.Certificate()
	if err != nil {
		return diagnose.Outcome{Status: diagnose.Failure, Code: "certificate_unreadable", Detail: d}
	}
	d["certificate_not_before"], d["certificate_not_after"] = cert.NotBefore.UTC(), cert.NotAfter.UTC()
	if ca, err := ids.CA(); err == nil {
		d["ca_not_after"] = ca.NotAfter.UTC()
	}
	now := time.Now()
	switch {
	case now.After(cert.NotAfter):
		return diagnose.Outcome{Status: diagnose.Failure, Code: "certificate_expired", Detail: d}
	case now.Before(cert.NotBefore):
		return diagnose.Outcome{Status: diagnose.Failure, Code: "certificate_not_yet_valid", Detail: d}
	}
	return diagnose.OK(d)
}

// release is what a revision's meta.json says, without its secrets.
type release struct {
	Revision      uint64 `json:"revision"`
	ConfigDigest  string `json:"config_digest"`
	EngineVersion string `json:"engine_version"`
}

func (o Options) readRelease(link string) (*release, string, error) {
	dir, err := filepath.EvalSymlinks(o.path(link))
	if err != nil {
		return nil, "", err
	}
	var r release
	if err := state.ReadJSON(filepath.Join(dir, "meta.json"), &r); err != nil {
		return nil, dir, err
	}
	return &r, dir, nil
}

func (o Options) configuration(context.Context) diagnose.Outcome {
	d := map[string]any{}
	var dep state.Deployment
	if err := state.ReadJSON(o.path("deployment.json"), &dep); err == nil {
		d["active_revision"], d["lkg_revision"], d["engine_version"] = dep.ActiveRevision, dep.LKGRevision, dep.EngineVersion
	} else if !errors.Is(err, os.ErrNotExist) {
		return diagnose.Fail("deployment_unreadable", err)
	}
	for _, l := range []string{"current", "lkg"} {
		if r, _, err := o.readRelease(l); err == nil {
			d[l] = r
		}
	}
	if len(d) == 0 {
		return diagnose.Outcome{Status: diagnose.Skipped, Code: "no_configuration", Detail: "no configuration was deployed to this Host yet"}
	}
	return diagnose.OK(d)
}

func (o Options) upgrades(context.Context) diagnose.Outcome {
	b, err := os.ReadFile(o.path("agent", "upgrade.json"))
	if errors.Is(err, os.ErrNotExist) {
		return diagnose.OK(map[string]any{"last": nil, "note": "the Agent was not upgraded or switched back on this Host"})
	}
	if err != nil {
		return diagnose.Fail("upgrade_record_unreadable", err)
	}
	var rec map[string]any
	if err := json.Unmarshal(b, &rec); err != nil {
		return diagnose.Fail("upgrade_record_unreadable", err)
	}
	// The Agent keeps its last upgrade or switch back; the control plane
	// keeps the ones before.
	return diagnose.OK(map[string]any{"last": rec})
}

func (o Options) host(context.Context) diagnose.Outcome {
	f := facts.Collect(o.Version, "", "")
	d := map[string]any{"hostname": f.Hostname, "os": f.Os, "arch": f.Arch, "kernel": f.Kernel, "distro": f.Distro,
		"distro_version": f.DistroVersion, "init_system": f.InitSystem, "addresses": f.Addresses, "virtualization": f.Virtualization}
	return diagnose.OK(d)
}

func (o Options) clock(context.Context) diagnose.Outcome {
	d := map[string]any{"host_time": time.Now().UTC()}
	synced, syncOK := clockskew.Synchronized()
	if syncOK {
		d["ntp_synchronized"] = synced
	}
	var rec clockskew.Record
	err := state.ReadJSON(o.path(clockskew.File), &rec)
	if err == nil {
		d["last_measurement"] = rec
	}
	switch {
	case syncOK && !synced:
		return diagnose.Outcome{Status: diagnose.Failure, Code: "clock_unsynchronized",
			Detail: withNote(d, "the kernel says the clock is not synchronized: enable chrony or systemd-timesyncd")}
	case rec.OffsetMS != nil && (*rec.OffsetMS >= 5000 || *rec.OffsetMS <= -5000):
		return diagnose.Outcome{Status: diagnose.Failure, Code: "clock_offset",
			Detail: withNote(d, "the clock is 5 seconds or more from the control plane's: enable chrony or systemd-timesyncd")}
	case rec.OffsetMS == nil:
		return diagnose.Outcome{Status: diagnose.Unknown, Code: "not_measured",
			Detail: withNote(d, "the running Agent has not measured the clock against the control plane yet")}
	}
	return diagnose.OK(d)
}

func withNote(d map[string]any, note string) map[string]any {
	d["note"] = note
	return d
}

func (o Options) virtualization(context.Context) diagnose.Outcome {
	kind := virt.Detect()
	d := map[string]any{"virtualization": kind}
	cores, coresOK, mem, memOK := virt.Probe{}.Limits()
	if coresOK {
		d["cgroup_cpu_limit_cores"] = cores
	}
	if memOK {
		d["cgroup_memory_limit_bytes"] = mem
	}
	if virt.IsContainer(kind) && !memOK {
		d["note"] = "a container with no visible memory limit: /proc shows the machine's memory, which this Host may not have"
	}
	return diagnose.OK(d)
}

func (o Options) queues(context.Context) diagnose.Outcome {
	d := map[string]any{}
	count := func(file, field string) {
		var m map[string]json.RawMessage
		if err := state.ReadJSON(o.path(file), &m); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				d[strings.TrimSuffix(file, ".json")+"_error"] = err.Error()
			}
			return
		}
		var q []json.RawMessage
		json.Unmarshal(m[field], &q)
		d[strings.TrimSuffix(file, ".json")+"_queued"] = len(q)
		if raw, ok := m["dropped"]; ok {
			var n uint64
			json.Unmarshal(raw, &n)
			d[strings.TrimSuffix(file, ".json")+"_dropped"] = n
		}
	}
	count("audit-queue.json", "queue")
	count("usage.json", "queue")
	count("device-sources.json", "queue")
	if es, err := os.ReadDir(auditlog.InboxDir(o.StateDir)); err == nil {
		d["audit_inbox"] = len(es)
	}
	return diagnose.OK(d)
}

// enginePID is the engine's process from engine.pid, if it runs.
func (o Options) enginePID() (int, string) {
	b, err := os.ReadFile(o.path("engine.pid"))
	if err != nil {
		return 0, ""
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return 0, ""
	}
	comm, err := os.ReadFile(o.proc(strconv.Itoa(pid), "comm"))
	if err != nil {
		return 0, ""
	}
	return pid, strings.TrimSpace(string(comm))
}

func (o Options) engineProcess(context.Context) diagnose.Outcome {
	pid, comm := o.enginePID()
	if pid == 0 {
		return diagnose.Outcome{Status: diagnose.Failure, Code: "engine_not_running", Detail: "engine.pid names no running process"}
	}
	d := map[string]any{"pid": pid, "process": comm}
	if b, err := os.ReadFile(o.proc(strconv.Itoa(pid), "status")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "VmRSS:"); ok {
				d["rss"] = strings.TrimSpace(v)
			}
		}
	}
	return diagnose.OK(d)
}

// engineCheck runs the engine's own check of the current configuration and
// keeps its exit status only: the output can quote the configuration.
func (o Options) engineCheck(ctx context.Context) diagnose.Outcome {
	r, dir, err := o.readRelease("current")
	if errors.Is(err, os.ErrNotExist) {
		return diagnose.Outcome{Status: diagnose.Skipped, Code: "no_configuration"}
	}
	if err != nil {
		return diagnose.Fail("release_unreadable", err)
	}
	bin := o.path("engines", singbox.EngineName, r.EngineVersion, singbox.BinaryName)
	if _, err := os.Stat(bin); err != nil {
		return diagnose.Fail("engine_missing", err)
	}
	cmd := exec.CommandContext(ctx, bin, "check", "-c", filepath.Join(dir, "config.json"), "-D", o.StateDir)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	err = cmd.Run()
	d := map[string]any{"revision": r.Revision, "engine_version": r.EngineVersion}
	var ee *exec.ExitError
	switch {
	case err == nil:
		return diagnose.OK(d)
	case ctx.Err() != nil:
		return diagnose.Outcome{Status: diagnose.Unknown, Code: diagnose.CodeTimeout, Detail: d}
	case errors.As(err, &ee):
		d["exit_code"] = ee.ExitCode()
		return diagnose.Outcome{Status: diagnose.Failure, Code: "engine_check_failed", Detail: d}
	}
	return diagnose.Fail("engine_check_not_run", err)
}

func (o Options) resources(context.Context) diagnose.Outcome {
	pid, _ := o.enginePID()
	r := &sysstat.Reader{Proc: o.Proc}
	s := r.Read(o.StateDir, pid)
	d := map[string]any{"cpu_cores": s.CpuCores, "memory_total_bytes": s.MemoryTotalBytes, "memory_available_bytes": s.MemoryAvailableBytes,
		"swap_total_bytes": s.SwapTotalBytes, "swap_free_bytes": s.SwapFreeBytes, "disk_path": s.DiskPath,
		"disk_total_bytes": s.DiskTotalBytes, "disk_available_bytes": s.DiskAvailableBytes, "uptime_seconds": s.UptimeSeconds,
		"engine_rss_bytes": s.EngineRssBytes}
	if s.Load1 != nil {
		d["load1"] = *s.Load1
	}
	if s.DiskTotalBytes > 0 && s.DiskAvailableBytes < s.DiskTotalBytes/20 {
		return diagnose.Outcome{Status: diagnose.Failure, Code: "disk_low", Detail: d}
	}
	if s.MemoryTotalBytes > 0 && s.MemoryAvailableBytes < s.MemoryTotalBytes/20 {
		return diagnose.Outcome{Status: diagnose.Failure, Code: "memory_low", Detail: d}
	}
	return diagnose.OK(d)
}

func (o Options) enrolled() (*state.Enrollment, error) {
	return (&state.Dir{Path: o.StateDir}).LoadEnrollment()
}

func (o Options) dns(ctx context.Context) diagnose.Outcome {
	e, err := o.enrolled()
	if err != nil {
		return diagnose.Fail("not_enrolled", err)
	}
	host, _, err := net.SplitHostPort(e.Server)
	if err != nil {
		return diagnose.Fail("bad_server_address", err)
	}
	if net.ParseIP(host) != nil {
		return diagnose.Outcome{Status: diagnose.Skipped, Code: "address_not_name", Detail: map[string]any{"server": e.Server}}
	}
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return diagnose.Fail("dns_failed", err)
	}
	return diagnose.OK(map[string]any{"server": e.Server, "addresses": addrs})
}

func (o Options) tcp(ctx context.Context) diagnose.Outcome {
	e, err := o.enrolled()
	if err != nil {
		return diagnose.Fail("not_enrolled", err)
	}
	start := time.Now()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.Server)
	if err != nil {
		return diagnose.Fail("tcp_failed", err)
	}
	c.Close()
	return diagnose.OK(map[string]any{"server": e.Server, "connect_ms": time.Since(start).Milliseconds()})
}

// tls checks the control plane's certificate against the CA the Agent
// enrolled with, without a client certificate: the handshake shows
// whether this Host's clock is within the certificate's validity.
func (o Options) tls(ctx context.Context) diagnose.Outcome {
	e, err := o.enrolled()
	if err != nil {
		return diagnose.Fail("not_enrolled", err)
	}
	ca, err := identity.Store{Dir: o.StateDir}.CA()
	if err != nil {
		return diagnose.Fail("ca_unreadable", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	d := &tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: e.ServerName, RootCAs: pool}}
	c, err := d.DialContext(ctx, "tcp", e.Server)
	if err != nil {
		code := "tls_failed"
		if clockskew.IsTimeError(err) {
			code = "certificate_time"
		}
		return diagnose.Outcome{Status: diagnose.Failure, Code: code, Detail: map[string]any{"error": err.Error(), "host_time": time.Now().UTC()}}
	}
	defer c.Close()
	st := c.(*tls.Conn).ConnectionState()
	out := map[string]any{"server": e.Server, "server_name": e.ServerName, "tls_version": tls.VersionName(st.Version)}
	if len(st.PeerCertificates) > 0 {
		out["certificate_not_before"], out["certificate_not_after"] = st.PeerCertificates[0].NotBefore.UTC(), st.PeerCertificates[0].NotAfter.UTC()
	}
	return diagnose.OK(out)
}

// agentLog is the Agent's last log lines, redacted when written.
func (o Options) agentLog(ctx context.Context) diagnose.Outcome {
	logs := o.Logs
	if logs == nil {
		logs = systemLogs
	}
	lines, err := logs(ctx, logLines)
	if errors.Is(err, errNoLog) {
		return diagnose.Outcome{Status: diagnose.Unsupported, Code: "no_log_found", Detail: err.Error()}
	}
	if err != nil {
		return diagnose.Fail("log_unreadable", err)
	}
	return diagnose.OK(map[string]any{"lines": lines})
}

var errNoLog = errors.New("found neither the systemd journal nor " + OpenRCLog)

// systemLogs reads the journal of the Agent's unit, or the OpenRC log.
func systemLogs(ctx context.Context, n int) ([]string, error) {
	if facts.InitSystem() == "systemd" {
		if _, err := exec.LookPath("journalctl"); err == nil {
			out, err := exec.CommandContext(ctx, "journalctl", "--unit", "catboat-agent.service", "--lines", strconv.Itoa(n),
				"--no-pager", "--output", "short-iso", "--quiet").Output()
			if err != nil {
				return nil, fmt.Errorf("journalctl: %w", err)
			}
			return splitLines(string(out), n), nil
		}
	}
	b, err := tail(OpenRCLog, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoLog
	}
	if err != nil {
		return nil, err
	}
	return splitLines(string(b), n), nil
}

// tail reads at most the last max bytes of a file.
func tail(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > max {
		if _, err := f.Seek(-max, io.SeekEnd); err != nil {
			return nil, err
		}
	}
	return io.ReadAll(f)
}

func splitLines(s string, n int) []string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return []string{}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// Secrets are the values in the state directory that must never be
// written, so that they are taken out of log lines too: keys, passwords
// and credentials in the configurations and their metadata, the devices'
// keys and the private keys.
func Secrets(stateDir string) []string {
	var out []string
	// walk keeps strings under keys that name secrets, or every string
	// when all is set.
	var walk func(key string, v any, all bool)
	walk = func(key string, v any, all bool) {
		switch t := v.(type) {
		case string:
			if all || diagnose.SensitiveKey(key) || key == "uuid" || key == "short_id" || key == "credential" {
				out = append(out, t)
			}
		case []any:
			for _, x := range t {
				walk(key, x, all)
			}
		case map[string]any:
			for k, x := range t {
				walk(k, x, all || diagnose.SensitiveKey(k) || k == "static_users")
			}
		}
	}
	readJSON := func(p string, all bool) {
		b, err := os.ReadFile(p)
		if err != nil {
			return
		}
		var v any
		if json.Unmarshal(b, &v) != nil {
			return
		}
		walk("", v, all)
	}
	releases, _ := filepath.Glob(filepath.Join(stateDir, "releases", "*"))
	for _, r := range releases {
		readJSON(filepath.Join(r, "config.json"), false)
		readJSON(filepath.Join(r, "meta.json"), false)
	}
	readJSON(filepath.Join(stateDir, "users.json"), true) // every value is a device key
	for _, pattern := range []string{"*.pem", "certificates/*/*.pem", "agent/*.pem"} {
		files, _ := filepath.Glob(filepath.Join(stateDir, pattern))
		for _, f := range files {
			if !strings.Contains(filepath.Base(f), "key") {
				continue
			}
			if b, err := os.ReadFile(f); err == nil {
				out = append(out, pemBody(string(b))...)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// pemBody is each base64 line of a PEM file, so that no line of a key is
// written.
func pemBody(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "-----") {
			out = append(out, l)
		}
	}
	return out
}

// RecordAudit leaves agent.diagnose for the running Agent, which adds it to
// its audit queue and reports it with its next connection: this command
// can't write the queue the Agent holds.
func RecordAudit(stateDir, hostID string, sum *diagnose.Summary, network, showIPs bool) error {
	outcome := "succeeded"
	if sum.Interrupted {
		outcome = "interrupted"
	}
	counts := map[string]int{}
	for k, v := range sum.Counts {
		counts[string(k)] = v
	}
	return auditlog.Leave(stateDir, auditlog.InboxEvent{Action: AuditActionDiag, ResourceType: "host", ResourceID: hostID, Outcome: outcome,
		At: time.Now().UTC(), Payload: map[string]any{"sha256": sum.SHA256, "results": counts, "network": network, "show_ips": showIPs}})
}
