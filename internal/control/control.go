// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package control keeps the Agent's long-lived stream to the control plane
// and carries out the commands that arrive on it. The Agent always dials
// out, so Hosts never open a management port.
package control

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
	"github.com/packet-boats/catboat-agent/internal/auditlog"
	"github.com/packet-boats/catboat-agent/internal/clockskew"
	"github.com/packet-boats/catboat-agent/internal/engine/singbox"
	"github.com/packet-boats/catboat-agent/internal/enroll"
	"github.com/packet-boats/catboat-agent/internal/facts"
	"github.com/packet-boats/catboat-agent/internal/health"
	"github.com/packet-boats/catboat-agent/internal/identity"
	"github.com/packet-boats/catboat-agent/internal/latency"
	"github.com/packet-boats/catboat-agent/internal/probe"
	"github.com/packet-boats/catboat-agent/internal/selfupdate"
	"github.com/packet-boats/catboat-agent/internal/sources"
	"github.com/packet-boats/catboat-agent/internal/state"
	"github.com/packet-boats/catboat-agent/internal/sysstat"
	"github.com/packet-boats/catboat-agent/internal/uninstall"
	"github.com/packet-boats/catboat-agent/internal/usage"
)

// HeartbeatInterval is how often the Agent reports while connected. Labs
// shorten it with catboat-agent run --dev-heartbeat-interval.
var HeartbeatInterval = 15 * time.Second

// capabilities are the controller messages this Agent handles.
var capabilities = []string{"install_engine", "prepare", "activate", "verify", "commit", "rollback", "credentials", "probes", "sync_users",
	"budgets", "policy", "close", "report_usage", "report_audit", "report_device_sources", "max_ips", "controller_term", "endpoints",
	"reality_targets", "fallback_guards", "host_probes", "latency", "host_system", "decommission", "upgrade_agent",
	"rollback_agent", "route_health", "previous_keys", "ipv6", "issued_certificates", "clock_offset", "virtualization",
	"remove_certificates", "http_nodes", "listener_routing", "ss2022_single_key", "unit_takeover", "port_probes", "node_udp", "host_load"}

// Capabilities are the controller messages this Agent handles, as its
// heartbeat lists them.
func Capabilities() []string { return slices.Clone(capabilities) }

type Agent struct {
	StateDir      string
	Version       string
	SourceAddress string
	TrustedKeys   []ed25519.PublicKey
	Log           *slog.Logger
	// MeterInterfaces are the interfaces metered as hop_interface; empty
	// means every interface except lo.
	MeterInterfaces []string
	// ChaosUsage makes usage reporting reorder and repeat batches (lab only).
	ChaosUsage bool
	// EngineSystemd runs the engine as a systemd unit of its own,
	// chantey@<host>.service, instead of as a child process.
	EngineSystemd bool
	// EngineUser is the unprivileged user the engine runs as, as a unit or
	// as a child process; empty is root.
	EngineUser string
	// Releases are the Agent's own releases, for upgrades and rollbacks;
	// Run makes them from StateDir and Version when nil.
	Releases *selfupdate.Releases

	dir     *state.Dir
	ids     identity.Store
	enr     *state.Enrollment
	driver  *singbox.Driver
	ca      *x509.Certificate
	conn    *grpc.ClientConn
	sendMu  sync.Mutex
	stream  agentv1.AgentControl_ConnectClient
	work    chan *agentv1.ControllerEnvelope
	stateMu sync.Mutex
	dep     *state.Deployment
	ctlMu   sync.Mutex
	ctl     *state.Controller
	usage   *usage.Service
	sys     sysstat.Reader // CPU, memory and disk for the heartbeat
	skew    clockskew.Meter
	// clockSaved is the measurement last written to clockskew.File.
	clockSaved   clockskew.Record
	clockSavedAt time.Time
	audit        *auditlog.Log
	sources      *sources.Log
	// reconnect is set when a session ends on purpose, after a renewal.
	reconnect atomic.Bool
	probeMu   sync.Mutex
	probing   map[string]bool // operation IDs of probe requests running now
	latency   *latency.Responder
	health    *health.Runner
	// removed is set once the Host was removed and the Agent cleaned up;
	// done closes once the answer is sent, and the Agent stops.
	removed  atomic.Bool
	done     chan struct{}
	doneOnce sync.Once

	releases *selfupdate.Releases
	// handover is set once the Agent must replace itself with another of
	// its releases; Run returns it.
	handover atomic.Pointer[HandOver]
	// probationChecked is set once a release on probation found the engine
	// serving, and confirmed once the control plane kept the release.
	probationChecked atomic.Bool
	confirmed        atomic.Bool
	fetcher          selfupdate.Fetcher // a.fetch when nil; tests set it
	// lastUpgrade is the answer to the last upgrade or rollback request,
	// for the same request sent again while this one ran. Only the worker
	// uses it.
	lastUpgradeOp    string
	lastUpgradeReply *agentv1.AgentEnvelope

	// servedChecks holds the certificate IDs whose served chain is being
	// checked after an install (confirmServed).
	servedChecks sync.Map
}

var errRenewed = errors.New("certificate renewed")

func (a *Agent) Run(ctx context.Context) error {
	if Decommissioned(a.StateDir) {
		return ErrDecommissioned
	}
	// What runs for the Agent stops with it.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a.done = make(chan struct{})
	a.dir = &state.Dir{Path: a.StateDir}
	a.releases = a.Releases
	if a.releases == nil {
		a.releases = &selfupdate.Releases{StateDir: a.StateDir, Version: a.Version, Log: a.Log}
	}
	if a.releases.FreeBytes == nil {
		a.releases.FreeBytes = sysstat.Free
	}
	a.ids = identity.Store{Dir: a.StateDir}
	enr, err := a.dir.LoadEnrollment()
	if err != nil {
		return fmt.Errorf("not enrolled (run %s enroll first): %w", uninstall.Binary, err)
	}
	a.enr = enr
	if a.ca, err = a.ids.CA(); err != nil {
		return err
	}
	if a.dep, err = a.dir.LoadDeployment(); err != nil {
		return err
	}
	if a.ctl, err = a.dir.LoadController(); err != nil {
		return err
	}
	a.audit = &auditlog.Log{Dir: a.StateDir, Log: a.Log}
	a.sources = &sources.Log{Dir: a.StateDir, Log: a.Log}
	a.latency = &latency.Responder{Log: a.Log, Source: a.SourceAddress}
	defer a.latency.Close()
	a.health = &health.Runner{StateDir: a.StateDir, Source: a.SourceAddress, CA: a.ca, Log: a.Log,
		Report: func(r *agentv1.RouteHealthReport) error {
			return a.send(&agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_RouteHealth{RouteHealth: r}})
		}}
	if err := a.health.Load(); err != nil {
		a.Log.Warn("route checks not loaded; they come again when the control plane connects", "err", err)
	}
	a.usage = &usage.Service{StateDir: a.StateDir, Log: a.Log, Audit: a.audit, Sources: a.sources, Interfaces: a.MeterInterfaces,
		Chaos: a.ChaosUsage}
	a.driver = &singbox.Driver{StateDir: a.StateDir, Log: a.Log, Hooks: a.usage, User: a.EngineUser, OnTakeover: a.auditTakeover}
	if a.EngineSystemd {
		id := strings.ReplaceAll(a.enr.HostID, "-", "")
		a.driver.Unit = "chantey@" + id[:min(8, len(id))] + ".service"
		a.Log.Info("the engine runs as a systemd unit", "unit", a.driver.Unit, "user", a.EngineUser)
	} else {
		a.Log.Info("the engine runs as a child process", "user", a.EngineUser)
	}
	if err := a.usage.Open(a.driver); err != nil {
		return err
	}
	a.usage.OnBudgetStatus(func(st *agentv1.BudgetStatus) {
		// Unsolicited: a budget slice ran low or the local policy changed.
		if err := a.send(&agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_Budgets{Budgets: st}}); err != nil {
			a.Log.Debug("budget status not sent", "err", err)
		}
	})
	defer a.driver.Shutdown()

	// Keep serving the last configuration while the control plane is away.
	if err := a.driver.Resume(ctx); err != nil {
		a.Log.Error("could not resume the current release", "err", err)
	}
	a.startProbation(ctx)

	go a.usage.Run(ctx)
	go a.sources.Run(ctx)
	// Route checks run whether or not the control plane is reachable.
	go a.health.Run(ctx)

	a.work = make(chan *agentv1.ControllerEnvelope, 64)
	go a.worker(ctx)

	backoff := time.Second
	next := 0 // index into servers()
	for ctx.Err() == nil {
		if h := a.handover.Load(); h != nil {
			return h
		}
		servers := a.servers()
		server := servers[next%len(servers)]
		start := time.Now()
		err := a.session(ctx, server)
		if a.removed.Load() {
			return ErrDecommissioned
		}
		if ctx.Err() != nil {
			return nil
		}
		if h := a.handover.Load(); h != nil {
			return h
		}
		if refusedAsRemoved(err) {
			a.cleanupRefused()
			return ErrDecommissioned
		}
		if errors.Is(err, errRenewed) {
			// Not a failure: reconnect at once with the new certificate.
			backoff = time.Second
			continue
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		// Try the next node at once; back off only after trying them all.
		next = (next + 1) % len(servers)
		wait := backoff
		if next != 0 {
			wait = time.Second
		}
		a.Log.Warn("control stream ended; reconnecting", "server", server, "err", err, "in", wait)
		if clockskew.IsTimeError(err) {
			a.clockTLSError(err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-a.done: // a release on probation failed
		case <-time.After(wait + time.Duration(rand.Int64N(int64(time.Second)))):
		}
		if next == 0 {
			backoff = min(backoff*2, time.Minute)
		}
	}
	return nil
}

// servers returns the control plane addresses to try, in order: the nodes
// from ControlPlaneEndpoints, then the address the Agent enrolled with, so
// that a wrong list cannot cut the Agent off.
func (a *Agent) servers() []string {
	a.ctlMu.Lock()
	defer a.ctlMu.Unlock()
	out := slices.Clone(a.ctl.Endpoints)
	if !slices.Contains(out, a.enr.Server) {
		out = append(out, a.enr.Server)
	}
	return out
}

// setEndpoints keeps the control plane nodes to try. Addresses that are not
// host:port are dropped.
func (a *Agent) setEndpoints(m *agentv1.ControlPlaneEndpoints) {
	var list []string
	for _, addr := range m.Addresses {
		if _, _, err := net.SplitHostPort(addr); err != nil || slices.Contains(list, addr) {
			a.Log.Warn("ignoring a control plane endpoint", "address", addr)
			continue
		}
		list = append(list, addr)
	}
	a.ctlMu.Lock()
	defer a.ctlMu.Unlock()
	if slices.Equal(list, a.ctl.Endpoints) {
		return
	}
	next := &state.Controller{Generation: a.ctl.Generation, Term: a.ctl.Term, Endpoints: list}
	if err := a.dir.SaveController(next); err != nil {
		a.Log.Error("could not save the control plane endpoints", "err", err)
		return
	}
	a.ctl = next
	a.Log.Info("control plane endpoints updated", "endpoints", list)
}

func (a *Agent) dial(server string) (*grpc.ClientConn, error) {
	tlsConf, err := a.ids.ClientTLS(a.enr.ServerName)
	if err != nil {
		return nil, err
	}
	return grpc.NewClient(server,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConf)),
		grpc.WithContextDialer(enroll.Dialer(a.SourceAddress)))
}

func (a *Agent) session(ctx context.Context, server string) error {
	cc, err := a.dial(server)
	if err != nil {
		return err
	}
	defer cc.Close()
	a.conn = cc
	client := agentv1.NewAgentControlClient(cc)

	if a.ids.NeedsRenewal(time.Now()) {
		// A certificate that expired while offline renews here too; the
		// control plane re-authenticates it.
		if err := a.renew(ctx, client); err != nil {
			a.Log.Warn("certificate renewal failed", "err", err)
		} else {
			// The stream must present the new certificate.
			cc.Close()
			if cc, err = a.dial(server); err != nil {
				return err
			}
			defer cc.Close()
			a.conn = cc
			client = agentv1.NewAgentControlClient(cc)
		}
	}

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-a.done: // the Host was removed
			cancel()
		case <-sctx.Done():
		}
	}()
	stream, err := client.Connect(sctx)
	if err != nil {
		return err
	}
	a.sendMu.Lock()
	a.stream = stream
	a.sendMu.Unlock()
	a.Log.Info("connected to control plane", "server", server)

	if err := a.heartbeat(); err != nil {
		// The stream's status says why, such as a Host that was removed.
		if _, rerr := stream.Recv(); rerr != nil && !errors.Is(rerr, io.EOF) {
			return rerr
		}
		return err
	}
	a.reportUpgrade()
	a.reportCertificates()
	a.audit.ImportInbox()
	go a.report(sctx, "usage", func() error { return a.usage.Report(sctx, client) })
	go a.report(sctx, "audit", func() error { return a.audit.Report(sctx, client) })
	go a.report(sctx, "device sources", func() error { return a.sources.Report(sctx, client) })
	go func() {
		t := time.NewTicker(HeartbeatInterval)
		defer t.Stop()
		renewed := false
		for {
			select {
			case <-sctx.Done():
				return
			case <-t.C:
				if err := a.heartbeat(); err != nil {
					cancel()
					return
				}
				// Events catboat-agent diagnose left while connected.
				a.audit.ImportInbox()
				// A session can outlive half the certificate's lifetime.
				// Streams opened later on this connection would still
				// present the old certificate, so reconnect with the new one,
				// once per session.
				if !renewed && a.ids.NeedsRenewal(time.Now()) {
					if err := a.renew(sctx, client); err != nil {
						a.Log.Warn("certificate renewal failed", "err", err)
						continue
					}
					renewed = true
					if a.ids.NeedsRenewal(time.Now()) {
						a.Log.Warn("the renewed certificate is already past half its validity; check the clocks")
						continue
					}
					a.Log.Info("certificate renewed; reconnecting with it")
					a.reconnect.Store(true)
					cancel()
					return
				}
			}
		}
	}()

	for {
		msg, err := stream.Recv()
		if err != nil {
			if a.reconnect.Swap(false) {
				return errRenewed
			}
			if errors.Is(err, io.EOF) {
				return errors.New("control plane closed the stream")
			}
			return err
		}
		if err := a.checkTerm(msg); err != nil {
			return err
		}
		if ack, ok := msg.Body.(*agentv1.ControllerEnvelope_HeartbeatAck); ok {
			a.usage.Contact(ctx)
			a.clockAck(ack.HeartbeatAck)
			continue
		}
		select {
		case a.work <- msg:
		default:
			a.Log.Warn("command queue full; dropping command, the control plane will resend", "operation", msg.OperationId)
		}
	}
}

// checkTerm refuses a message from a control plane node that is no longer
// the leader: its (generation, term) is below the highest pair the Agent
// has seen. The pair is kept across restarts. Generation comes first because
// it is raised on purpose after the control plane is restored from a
// backup, whose term can be lower than the one the Agent saw last. A refused
// message is not run, and the session ends so that the Agent looks for the
// leader again.
func (a *Agent) checkTerm(msg *agentv1.ControllerEnvelope) error {
	a.ctlMu.Lock()
	defer a.ctlMu.Unlock()
	g, t := msg.Generation, msg.ControllerTerm
	if g < a.ctl.Generation || g == a.ctl.Generation && t < a.ctl.Term {
		a.Log.Warn("ignoring a command from a control plane node that is no longer the leader",
			"term", t, "highest_term", a.ctl.Term, "generation", g, "highest_generation", a.ctl.Generation)
		a.audit.Add("controller.stale_term", "host", a.enr.HostID, "succeeded", "command ignored",
			map[string]any{"operation_id": msg.OperationId, "term": t, "highest_term": a.ctl.Term,
				"generation": g, "highest_generation": a.ctl.Generation})
		return fmt.Errorf("command from term %d after term %d", t, a.ctl.Term)
	}
	if g == a.ctl.Generation && t == a.ctl.Term {
		return nil
	}
	next := &state.Controller{Generation: g, Term: t, Endpoints: a.ctl.Endpoints}
	if err := a.dir.SaveController(next); err != nil {
		// Without the record a restarted Agent could accept the old leader.
		return fmt.Errorf("could not save the controller term: %w", err)
	}
	if g > a.ctl.Generation {
		// The control plane was restored from a backup: it lacks the usage
		// it acknowledged after the backup, so report the kept snapshots
		// again. Not under ctlMu, which sending takes.
		from := a.ctl.Generation
		a.Log.Warn("the control plane was restored from a backup; following it and reporting kept usage again",
			"generation", g, "highest_generation", from)
		a.audit.Add("controller.generation_raised", "host", a.enr.HostID, "succeeded", "control plane restored from a backup",
			map[string]any{"generation": g, "previous_generation": from})
		if a.usage != nil {
			go func() {
				n := a.usage.Requeue()
				a.Log.Info("kept usage snapshots queued again", "snapshots", n)
			}()
		}
	}
	a.ctl = next
	return nil
}

// report keeps one reporting stream up for the life of a control session.
func (a *Agent) report(ctx context.Context, what string, run func() error) {
	for ctx.Err() == nil {
		err := run()
		if ctx.Err() != nil {
			return
		}
		a.Log.Warn("report stream ended; retrying", "stream", what, "err", err)
		select {
		case <-ctx.Done():
		case <-time.After(2*time.Second + time.Duration(rand.Int64N(int64(time.Second)))):
		}
	}
}

func (a *Agent) renew(ctx context.Context, client agentv1.AgentControlClient) error {
	key, err := identity.NewKey()
	if err != nil {
		return err
	}
	csr, err := identity.CSR(key, a.enr.AgentID)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := client.RenewCertificate(ctx, &agentv1.RenewCertificateRequest{CsrDer: csr})
	if err != nil {
		return err
	}
	return a.ids.Save(key, resp.CertificateDer, nil)
}

func (a *Agent) send(env *agentv1.AgentEnvelope) error {
	env.AgentId = a.enr.AgentID
	// The highest generation seen, so that a control plane restored from an
	// older backup can tell it is behind.
	a.ctlMu.Lock()
	env.Generation = a.ctl.Generation
	a.ctlMu.Unlock()
	if rel, _, _ := a.driver.Running(); rel != nil {
		env.ObservedRevision = rel.Revision
	}
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	if a.stream == nil {
		return errors.New("not connected")
	}
	return a.stream.Send(env)
}

// closeSend ends the control stream from the Agent's side.
func (a *Agent) closeSend() {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	if a.stream != nil {
		a.stream.CloseSend()
	}
}

// engineMode is how the engine runs, as the Host's facts report it.
func (a *Agent) engineMode() string {
	if a.EngineSystemd {
		return facts.EngineSystemdUnit
	}
	return facts.EngineChildProcess
}

func (a *Agent) heartbeat() error {
	hb := &agentv1.Heartbeat{
		ProtocolVersion: agentv1.ProtocolVersion_PROTOCOL_VERSION_1,
		AgentVersion:    a.Version,
		Capabilities:    capabilities,
		Facts:           facts.Collect(a.Version, a.SourceAddress, a.engineMode()),
		SentAt:          timestamppb.New(a.skew.Sent()),
		LkgRevision:     a.driver.LKGRevision(),
		Engine:          &agentv1.EngineStatus{Engine: singbox.EngineName},
		AgentRelease:    a.agentRelease(),
	}
	rel, pid, startedAt := a.driver.Running()
	if rel == nil {
		pid = 0
	}
	hb.System = a.sys.Read(a.StateDir, pid)
	hostLimits(hb.System)
	if off, _, _, ok := a.skew.Offset(); ok {
		ms := off.Milliseconds()
		hb.System.ClockOffsetMs = &ms
	}
	if rel != nil {
		hb.Engine.Version = rel.EngineVersion
		hb.Engine.Running = true
		hb.Engine.Pid = int32(pid)
		hb.Engine.ConfigDigest = rel.ConfigDigest
		hb.Engine.ActiveRevision = rel.Revision
		hb.Engine.StartedAtUnixMs = startedAt
		hb.Engine.OpenConnections = uint32(a.usage.OpenConnections())
	}
	return a.send(&agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_Heartbeat{Heartbeat: hb}})
}

// worker runs commands one at a time, in the order they arrive.
func (a *Agent) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-a.work:
			if msg.GetProbes() != nil {
				a.probeAsync(ctx, msg)
				continue
			}
			reply := a.handle(ctx, msg)
			if reply == nil {
				continue
			}
			reply.OperationId = msg.OperationId
			if err := a.send(reply); err != nil {
				a.Log.Warn("could not send result; it is kept for the resend", "operation", msg.OperationId, "err", err)
			}
			if a.removed.Load() || a.handover.Load() != nil {
				// Nothing else runs. Ending the stream from this side lets
				// the control plane read the answer before the stream goes.
				a.closeSend()
				time.AfterFunc(5*time.Second, func() { a.doneOnce.Do(func() { close(a.done) }) })
				return
			}
		}
	}
}

// probeAsync runs a probe request on a goroutine of its own: checking
// sites and Nodes from the Host can take longer than other commands should
// wait. A resend of a request that is still running is dropped, since its
// answer is on the way.
func (a *Agent) probeAsync(ctx context.Context, msg *agentv1.ControllerEnvelope) {
	a.probeMu.Lock()
	if a.probing == nil {
		a.probing = map[string]bool{}
	}
	if a.probing[msg.OperationId] {
		a.probeMu.Unlock()
		return
	}
	a.probing[msg.OperationId] = true
	a.probeMu.Unlock()
	go func() {
		defer func() {
			a.probeMu.Lock()
			delete(a.probing, msg.OperationId)
			a.probeMu.Unlock()
		}()
		reply := a.nodeProbes(ctx, msg.GetProbes())
		reply.OperationId = msg.OperationId
		if err := a.send(reply); err != nil {
			a.Log.Warn("could not send probe results; the control plane will ask again", "operation", msg.OperationId, "err", err)
		}
	}()
}

func bodyKey(msg *agentv1.ControllerEnvelope) string {
	kind := "unknown"
	var rev uint64
	switch b := msg.Body.(type) {
	case *agentv1.ControllerEnvelope_Prepare:
		kind, rev = "prepare", b.Prepare.Revision
	case *agentv1.ControllerEnvelope_Activate:
		kind, rev = "activate", b.Activate.Revision
	case *agentv1.ControllerEnvelope_Verify:
		kind, rev = "verify", b.Verify.Revision
	case *agentv1.ControllerEnvelope_Commit:
		kind, rev = "commit", b.Commit.Revision
	case *agentv1.ControllerEnvelope_Rollback:
		kind, rev = "rollback", b.Rollback.ToRevision
	case *agentv1.ControllerEnvelope_InstallEngine:
		kind = "install_engine/" + b.InstallEngine.Version
	case *agentv1.ControllerEnvelope_GenerateCertificateKey:
		kind = "certificate_key/" + b.GenerateCertificateKey.CertificateId // a resent rotation rotates once
	default:
		return ""
	}
	return fmt.Sprintf("%s/%s/%d", msg.OperationId, kind, rev)
}

// handle runs one command. A command that was already completed under the
// same operation ID is answered from memory, not run again.
func (a *Agent) handle(ctx context.Context, msg *agentv1.ControllerEnvelope) *agentv1.AgentEnvelope {
	key := ""
	if msg.OperationId != "" {
		key = bodyKey(msg)
	}
	if key != "" {
		a.stateMu.Lock()
		prev, ok := a.dep.Completed[key]
		a.stateMu.Unlock()
		if ok {
			var env agentv1.AgentEnvelope
			if proto.Unmarshal(prev, &env) == nil {
				return &env
			}
		}
	}
	reply := a.dispatch(ctx, msg)
	if key != "" && reply != nil {
		if b, err := proto.Marshal(reply); err == nil {
			a.stateMu.Lock()
			a.dep.Completed[key] = b
			if rel, _, _ := a.driver.Running(); rel != nil {
				a.dep.ActiveRevision, a.dep.EngineVersion = rel.Revision, rel.EngineVersion
			}
			a.dep.LKGRevision = a.driver.LKGRevision()
			err := a.dir.SaveDeployment(a.dep)
			a.stateMu.Unlock()
			if err != nil {
				a.Log.Error("could not save deployment state", "err", err)
			}
		}
	}
	return reply
}

func (a *Agent) dispatch(ctx context.Context, msg *agentv1.ControllerEnvelope) *agentv1.AgentEnvelope {
	switch b := msg.Body.(type) {
	case *agentv1.ControllerEnvelope_InstallEngine:
		return a.installEngine(ctx, b.InstallEngine)
	case *agentv1.ControllerEnvelope_Prepare:
		return a.prepare(ctx, b.Prepare)
	case *agentv1.ControllerEnvelope_Activate:
		err := a.driver.Activate(ctx, b.Activate.Revision, b.Activate.ConfigDigest)
		return a.deploymentEvent(b.Activate.Revision, agentv1.DeploymentPhase_DEPLOYMENT_PHASE_ACTIVATE, err, nil)
	case *agentv1.ControllerEnvelope_Verify:
		probes, err := a.verify(ctx, b.Verify.Revision)
		err = a.driver.VerifyDone(ctx, b.Verify.Revision, err)
		return a.deploymentEvent(b.Verify.Revision, agentv1.DeploymentPhase_DEPLOYMENT_PHASE_VERIFY, err, probes)
	case *agentv1.ControllerEnvelope_Commit:
		err := a.driver.Commit(b.Commit.Revision)
		return a.deploymentEvent(b.Commit.Revision, agentv1.DeploymentPhase_DEPLOYMENT_PHASE_COMMIT, err, nil)
	case *agentv1.ControllerEnvelope_Rollback:
		err := a.driver.Rollback(ctx)
		return a.deploymentEvent(b.Rollback.ToRevision, agentv1.DeploymentPhase_DEPLOYMENT_PHASE_ROLLBACK, err, nil)
	case *agentv1.ControllerEnvelope_Credentials:
		return a.credentials(ctx, b.Credentials)
	case *agentv1.ControllerEnvelope_Probes:
		return a.nodeProbes(ctx, b.Probes)
	case *agentv1.ControllerEnvelope_SyncUsers:
		start := time.Now()
		a.usage.SetUsers(b.SyncUsers.Inbounds)
		want := map[string]map[string]string{}
		for _, in := range b.SyncUsers.Inbounds {
			want[in.InboundTag] = inboundUsers(in)
		}
		ack := &agentv1.EnforcementAck{Result: agentv1.Result_RESULT_OK}
		if err := a.driver.SyncUsers(ctx, want); err != nil {
			ack.Result, ack.ErrorDetail = agentv1.Result_RESULT_FAILED, err.Error()
		}
		ack.LatencyMs = time.Since(start).Milliseconds()
		return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_Enforcement{Enforcement: ack}}
	case *agentv1.ControllerEnvelope_Budgets:
		st := a.usage.ApplyBudgets(ctx, b.Budgets)
		return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_Budgets{Budgets: st}}
	case *agentv1.ControllerEnvelope_Policy:
		a.usage.SetPolicy(b.Policy)
		return nil
	case *agentv1.ControllerEnvelope_Endpoints:
		a.setEndpoints(b.Endpoints)
		return nil
	case *agentv1.ControllerEnvelope_LatencyResponder:
		m := b.LatencyResponder
		if err := a.latency.Configure(m.Port, m.Allow, m.Token, m.Ipv6Address); err != nil {
			a.Log.Warn("can't answer latency checks", "port", m.Port, "err", err)
		}
		return nil
	case *agentv1.ControllerEnvelope_RouteHealth:
		if err := a.health.Set(b.RouteHealth); err != nil {
			a.Log.Error("could not keep the route checks", "err", err)
		}
		return nil
	case *agentv1.ControllerEnvelope_GenerateCertificateKey:
		if !b.GenerateCertificateKey.SelfSigned {
			return a.certificateRequest(b.GenerateCertificateKey)
		}
		return a.selfSigned(b.GenerateCertificateKey)
	case *agentv1.ControllerEnvelope_InstallCertificate:
		return a.installCertificate(b.InstallCertificate)
	case *agentv1.ControllerEnvelope_RemoveCertificates:
		// Run again when resent: what it removes depends on the moment.
		return a.removeCertificates(msg.OperationId, b.RemoveCertificates)
	case *agentv1.ControllerEnvelope_Decommission:
		return a.decommission(ctx, b.Decommission)
	case *agentv1.ControllerEnvelope_UpgradeAgent, *agentv1.ControllerEnvelope_RollbackAgent:
		// The control plane sends a request again while it runs; staging
		// once is enough, and a refused request stays refused.
		if msg.OperationId != "" && msg.OperationId == a.lastUpgradeOp {
			return proto.Clone(a.lastUpgradeReply).(*agentv1.AgentEnvelope)
		}
		var reply *agentv1.AgentEnvelope
		if m := msg.GetUpgradeAgent(); m != nil {
			reply = a.upgradeAgent(ctx, msg.OperationId, m)
		} else {
			reply = a.rollbackAgent(ctx, msg.OperationId, msg.GetRollbackAgent())
		}
		a.lastUpgradeOp, a.lastUpgradeReply = msg.OperationId, proto.Clone(reply).(*agentv1.AgentEnvelope)
		return reply
	case *agentv1.ControllerEnvelope_ConfirmAgentUpgrade:
		return a.confirmAgentUpgrade(b.ConfirmAgentUpgrade)
	case *agentv1.ControllerEnvelope_Close:
		start := time.Now()
		n, err := a.usage.Close(ctx, b.Close.CredentialIds, b.Close.ConnectionIds)
		ack := &agentv1.EnforcementAck{Result: agentv1.Result_RESULT_OK, LatencyMs: time.Since(start).Milliseconds()}
		if err != nil {
			ack.Result, ack.ErrorDetail = agentv1.Result_RESULT_FAILED, err.Error()
		}
		a.Log.Info("closed connections on request", "connections", n)
		return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_Enforcement{Enforcement: ack}}
	default:
		return unsupported(msg)
	}
}

// selfSigned makes, or keeps, a self-signed certificate for the engine's TLS
// inbounds and returns what clients pin.
func (a *Agent) selfSigned(m *agentv1.GenerateCertificateKey) *agentv1.AgentEnvelope {
	ready := &agentv1.CertificateKeyReady{CertificateId: m.CertificateId, Result: agentv1.Result_RESULT_OK}
	c, err := a.driver.SelfSignedCertificate(m.CertificateId, m.KeyType, m.DnsNames, m.RotateKey)
	if err != nil {
		ready.Result, ready.ErrorDetail = agentv1.Result_RESULT_FAILED, err.Error()
		a.Log.Error("could not make a self-signed certificate", "certificate", m.CertificateId, "err", err)
	} else {
		ready.SpkiSha256, ready.CertificateDer = c.SPKISHA256[:], c.Certificate
		a.Log.Info("self-signed certificate ready", "certificate", m.CertificateId, "spki_sha256", hex.EncodeToString(c.SPKISHA256[:]))
	}
	return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_CertificateKey{CertificateKey: ready}}
}

// certificateRequest makes, or keeps, the key of a certificate a CA will
// sign, and returns its CSR. The key stays on the Host.
func (a *Agent) certificateRequest(m *agentv1.GenerateCertificateKey) *agentv1.AgentEnvelope {
	ready := &agentv1.CertificateKeyReady{CertificateId: m.CertificateId, Result: agentv1.Result_RESULT_OK}
	csr, spki, err := a.driver.CertificateRequest(m.CertificateId, m.KeyType, m.DnsNames, m.RotateKey)
	if err != nil {
		ready.Result, ready.ErrorDetail = agentv1.Result_RESULT_FAILED, err.Error()
		a.Log.Error("could not make a certificate request", "certificate", m.CertificateId, "err", err)
	} else {
		ready.CsrDer, ready.SpkiSha256 = csr, spki[:]
		a.Log.Info("certificate request ready", "certificate", m.CertificateId, "names", m.DnsNames, "new_key", m.RotateKey,
			"spki_sha256", hex.EncodeToString(spki[:]))
	}
	return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_CertificateKey{CertificateKey: ready}}
}

// installCertificate installs a chain a CA signed, and answers with every
// certificate the Host has; a failure is reported on the certificate's
// item, and the files in use stay.
func (a *Agent) installCertificate(m *agentv1.InstallCertificate) *agentv1.AgentEnvelope {
	got, err := a.driver.InstallCertificate(m.CertificateId, m.ChainPem, m.SharedPrivateKeyPem)
	if err == nil && m.Serial != "" && !sameSerial(m.Serial, got.Serial) {
		err = fmt.Errorf("the chain's serial is %s, not %s", got.Serial, m.Serial)
	}
	if err != nil {
		a.Log.Error("could not install a certificate", "certificate", m.CertificateId, "err", err)
	} else {
		a.Log.Info("certificate installed", "certificate", m.CertificateId, "serial", got.Serial, "not_after", got.NotAfter.UTC())
		go a.confirmServed(m.CertificateId, got.Serial)
	}
	env := a.servedCertificates()
	if err != nil {
		items := env.GetServedCertificates().Items
		i := slices.IndexFunc(items, func(s *agentv1.ServedCertificate) bool { return s.CertificateId == m.CertificateId })
		if i < 0 {
			items = append(items, &agentv1.ServedCertificate{CertificateId: m.CertificateId})
			i = len(items) - 1
		}
		items[i].ErrorDetail = err.Error()
		env.GetServedCertificates().Items = items
	}
	return env
}

// removeCertificates deletes the certificates the Host no longer needs,
// records each in the local audit, and answers with the certificates the
// Host still has.
func (a *Agent) removeCertificates(op string, m *agentv1.RemoveCertificates) *agentv1.AgentEnvelope {
	removed, err := a.driver.RemoveCertificates(m.KeepCertificateIds)
	if err != nil {
		a.Log.Error("could not remove the certificates the Host no longer needs", "err", err)
	}
	for _, c := range removed {
		p := map[string]any{"operation_id": op, "had_chain": c.Serial != "", "serial": c.Serial, "not_after": nil}
		if !c.NotAfter.IsZero() {
			p["not_after"] = c.NotAfter.UTC().Format(time.RFC3339)
		}
		if c.Err != nil {
			a.Log.Error("could not remove a certificate", "certificate", c.ID, "err", c.Err)
			a.audit.Add("certificate.remove", "certificate", c.ID, "failed", c.Err.Error(), p)
			continue
		}
		a.Log.Info("removed a certificate the Host no longer needs", "certificate", c.ID, "serial", c.Serial)
		a.audit.Add("certificate.remove", "certificate", c.ID, "succeeded", "no longer used on this Host", p)
	}
	return a.servedCertificates()
}

// servedCertificates lists the certificates the engine can serve.
func (a *Agent) servedCertificates() *agentv1.AgentEnvelope {
	list, err := a.driver.ServedCertificates()
	if err != nil {
		a.Log.Warn("could not list the certificates", "err", err)
	}
	out := &agentv1.ServedCertificates{}
	for _, c := range list {
		out.Items = append(out.Items, &agentv1.ServedCertificate{CertificateId: c.ID, Serial: c.Serial, NotAfter: timestamppb.New(c.NotAfter)})
	}
	return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_ServedCertificates{ServedCertificates: out}}
}

// reportCertificates tells a control plane the Agent just connected to
// which certificates it has, so that one renewed while the Host was
// offline is sent now. A certificate the engine serves another chain of
// than its files hold says so on its item.
func (a *Agent) reportCertificates() {
	env := a.servedCertificates()
	ctx, cancel := context.WithTimeout(context.Background(), servedWait)
	defer cancel()
	for _, it := range env.GetServedCertificates().GetItems() {
		if _, bad, err := a.driver.CheckServed(ctx, it.CertificateId, it.Serial); err == nil && len(presentedOther(bad)) > 0 {
			it.ErrorDetail = servedDetail(presentedOther(bad))
			a.Log.Warn("the engine serves another certificate than the Host holds", "certificate", it.CertificateId, "serial", it.Serial, "detail", it.ErrorDetail)
		}
	}
	if err := a.send(env); err != nil {
		a.Log.Warn("could not report the certificates", "err", err)
	}
}

// servedWait is how long the engine has to serve a certificate just
// installed. It reloads the files by itself when they change, in about a
// second.
const servedWait = 10 * time.Second

// confirmServed checks, after an install, that every engine listener of
// the certificate presents the new chain. A listener that still presents
// another after servedWait is logged and named on the certificate's item of
// a ServedCertificates sent unasked, which the control plane records and
// alerts on. A listener that can't be asked (the engine is restarting, say)
// is only logged.
func (a *Agent) confirmServed(id, serial string) {
	if _, busy := a.servedChecks.LoadOrStore(id, serial); busy {
		return
	}
	defer a.servedChecks.Delete(id)
	ctx, cancel := context.WithTimeout(context.Background(), 2*servedWait)
	defer cancel()
	deadline := time.Now().Add(servedWait)
	for {
		n, bad, err := a.driver.CheckServed(ctx, id, serial)
		if err != nil {
			a.Log.Warn("could not check which certificate the engine serves", "certificate", id, "err", err)
			return
		}
		if len(bad) == 0 {
			if n > 0 {
				a.Log.Info("the engine serves the new certificate", "certificate", id, "serial", serial, "listeners", n)
			}
			return
		}
		if time.Now().After(deadline) {
			for _, b := range bad {
				if b.Err != nil {
					a.Log.Warn("could not ask an engine listener for its certificate", "certificate", id, "listener", b.String())
				}
			}
			other := presentedOther(bad)
			if len(other) == 0 {
				return
			}
			detail := servedDetail(other)
			a.Log.Warn("the engine still serves another certificate after the install", "certificate", id, "serial", serial, "detail", detail)
			env := a.servedCertificates()
			for _, it := range env.GetServedCertificates().GetItems() {
				if it.CertificateId == id {
					it.ErrorDetail = detail
				}
			}
			if err := a.send(env); err != nil {
				a.Log.Warn("could not report the certificates", "err", err)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// presentedOther keeps the listeners that presented another certificate.
func presentedOther(bad []singbox.ServedMismatch) []singbox.ServedMismatch {
	var out []singbox.ServedMismatch
	for _, b := range bad {
		if b.Err == nil {
			out = append(out, b)
		}
	}
	return out
}

// servedDetail says which listeners present which serial.
func servedDetail(bad []singbox.ServedMismatch) string {
	parts := make([]string, len(bad))
	for i, b := range bad {
		parts[i] = b.String()
	}
	return "the engine serves another certificate: " + strings.Join(parts, "; ") +
		". Restart the engine or redeploy the Host so it serves the one the Host holds"
}

// sameSerial compares two hex serial numbers, whatever their case and
// leading zeros.
func sameSerial(a, b string) bool {
	x, ok1 := new(big.Int).SetString(a, 16)
	y, ok2 := new(big.Int).SetString(b, 16)
	return ok1 && ok2 && x.Cmp(y) == 0
}

// unsupported answers a message this Agent does not handle, so that the
// stream stays up. The message is either one the protocol defines but this
// Agent does not act on yet, or one from a newer protocol that arrives as an
// unknown field; both are named by their field number.
func unsupported(msg *agentv1.ControllerEnvelope) *agentv1.AgentEnvelope {
	var field uint32
	m := msg.ProtoReflect()
	if fd := m.WhichOneof(m.Descriptor().Oneofs().ByName("body")); fd != nil {
		field = uint32(fd.Number())
	} else if u := m.GetUnknown(); len(u) > 0 {
		if num, _, n := protowire.ConsumeTag(u); n > 0 {
			field = uint32(num)
		}
	}
	return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_Unsupported{Unsupported: &agentv1.Unsupported{FieldNumber: field}}}
}

func (a *Agent) installEngine(ctx context.Context, m *agentv1.EngineInstall) *agentv1.AgentEnvelope {
	ev := &agentv1.EngineInstallEvent{Engine: m.Engine, Version: m.Version}
	if m.Engine != singbox.EngineName {
		ev.Result, ev.ErrorCode, ev.ErrorDetail = agentv1.Result_RESULT_FAILED, "engine_unsupported", m.Engine
		return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_EngineInstall{EngineInstall: ev}}
	}
	sum, err := a.driver.Install(ctx, m.Version, m.Manifest, m.ManifestSignature, a.TrustedKeys, a.fetch)
	if err != nil {
		ev.Result = agentv1.Result_RESULT_FAILED
		var ie *singbox.InstallError
		if errors.As(err, &ie) {
			ev.ErrorCode, ev.ErrorDetail = ie.Code, ie.Detail
		} else {
			ev.ErrorCode, ev.ErrorDetail = "install_failed", err.Error()
		}
		a.Log.Warn("engine install refused", "version", m.Version, "code", ev.ErrorCode, "detail", ev.ErrorDetail)
	} else {
		ev.Result, ev.BinarySha256 = agentv1.Result_RESULT_OK, sum
		a.Log.Info("engine installed", "version", m.Version, "sha256", sum)
	}
	return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_EngineInstall{EngineInstall: ev}}
}

func (a *Agent) fetch(ctx context.Context, name, sum string, w io.Writer) error {
	if a.conn == nil {
		return errors.New("not connected")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	s, err := agentv1.NewAgentControlClient(a.conn).FetchArtifact(ctx, &agentv1.FetchArtifactRequest{Name: name, Sha256: sum})
	if err != nil {
		return err
	}
	for {
		chunk, err := s.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := w.Write(chunk.Data); err != nil {
			return err
		}
	}
}

func (a *Agent) prepare(ctx context.Context, p *agentv1.PrepareDeployment) *agentv1.AgentEnvelope {
	rel := singbox.Release{Revision: p.Revision, ConfigDigest: p.ConfigDigest, EngineVersion: p.EngineVersion,
		TakeOverUnit: p.TakeOverUnit}
	for _, in := range p.ManagedInbounds {
		rel.ManagedInbounds = append(rel.ManagedInbounds, singbox.ManagedInbound{InboundTag: in.InboundTag, SSMPath: in.SsmPath,
			SSMPort: in.SsmPort, Users: inboundUsers(in), RouteInstanceID: in.RouteInstanceId, Ingress: in.Ingress,
			Routes: in.ListenerRoutes, SingleKey: in.SingleKey})
	}
	a.usage.SetUsers(p.ManagedInbounds)
	for _, g := range p.FallbackGuards {
		rel.FallbackGuards = append(rel.FallbackGuards, singbox.FallbackGuard{InboundTag: g.InboundTag,
			RouteInstanceID: g.RouteInstanceId, MaxConnectionBytes: g.MaxConnectionBytes})
	}
	for _, c := range p.PathChecks {
		rel.PathChecks = append(rel.PathChecks, singbox.PathCheck{
			RouteInstanceID: c.RouteInstanceId, SocksAddress: c.SocksAddress,
			SocksUsername: c.SocksUsername, SocksPassword: c.SocksPassword,
			EchoURL: c.EchoUrl, ExpectEgressAddress: c.ExpectEgressAddress,
		})
	}
	err := a.driver.Prepare(ctx, rel, p.EngineConfig)
	return a.deploymentEvent(p.Revision, agentv1.DeploymentPhase_DEPLOYMENT_PHASE_PREPARE, err, nil)
}

// inboundUsers maps the names of an inbound's users to their credentials on
// it. On an ingress inbound, a device's previous key is a user of its own;
// the usage service keeps it only while its grace lasts.
//
// On a shared listener a device has one user per route, named
// "<credential ID>@<route instance ID>", with the credential its
// ListenerUser gives; a single-key listener takes no previous key.
func inboundUsers(in *agentv1.ManagedInbound) map[string]string {
	users := map[string]string{}
	if len(in.ListenerRoutes) > 0 {
		for _, u := range in.Users {
			for _, l := range u.ListenerUsers {
				if l.ListenerTag == in.InboundTag {
					users[singbox.ListenerUserName(u.Name, l.RouteInstanceId)] = l.Credential
				}
			}
			p := u.Previous
			if !in.Ingress || in.SingleKey || p == nil {
				continue
			}
			for _, l := range p.ListenerUsers {
				if l.ListenerTag == in.InboundTag && l.Credential != "" {
					users[usage.PreviousListenerName(u.Name, l)] = l.Credential
				}
			}
		}
		return users
	}
	for _, u := range in.Users {
		users[u.Name] = credential(u.InboundCredentials, u.UserPsk, in.InboundTag)
		if p := u.Previous; in.Ingress && p != nil {
			// Empty when only shared listeners have an old credential.
			if c := credential(p.InboundCredentials, p.UserPsk, in.InboundTag); c != "" {
				users[usage.PreviousName(u.Name, p)] = c
			}
		}
	}
	return users
}

func listenerUsers(ls []*agentv1.ListenerUser) []singbox.ListenerUser {
	out := make([]singbox.ListenerUser, 0, len(ls))
	for _, l := range ls {
		out = append(out, singbox.ListenerUser{ListenerTag: l.ListenerTag, RouteInstanceID: l.RouteInstanceId, Credential: l.Credential})
	}
	return out
}

// credential is a user's credential on the inbound tag: the one given for
// that inbound, which other protocols than Shadowsocks 2022 need, else the
// Shadowsocks 2022 key psk.
func credential(perInbound map[string]string, psk, tag string) string {
	if c := perInbound[tag]; c != "" {
		return c
	}
	return psk
}

func (a *Agent) verify(ctx context.Context, rev uint64) ([]*agentv1.ProbeResult, error) {
	rel, _, _ := a.driver.Running()
	if rel == nil || rel.Revision != rev {
		return nil, &singbox.StepError{Code: "not_running", Detail: fmt.Sprintf("revision %d is not running", rev)}
	}
	var results []*agentv1.ProbeResult
	var failed []string
	for _, c := range rel.PathChecks {
		start := time.Now()
		ip, err := probe.EchoVia(ctx, c.SocksAddress, c.SocksUsername, c.SocksPassword, c.EchoURL, a.ca)
		r := &agentv1.ProbeResult{TargetId: c.RouteInstanceID, Property: "path", CheckedAt: timestamppb.Now(), LatencyMs: time.Since(start).Milliseconds(), Value: ip}
		switch {
		case err != nil:
			r.Result, r.ErrorDetail = agentv1.Result_RESULT_FAILED, err.Error()
		case c.ExpectEgressAddress != "" && ip != c.ExpectEgressAddress:
			r.Result, r.ErrorDetail = agentv1.Result_RESULT_FAILED, fmt.Sprintf("egress is %s, expected %s", ip, c.ExpectEgressAddress)
		default:
			r.Result = agentv1.Result_RESULT_OK
		}
		if r.Result != agentv1.Result_RESULT_OK {
			failed = append(failed, c.RouteInstanceID+": "+r.ErrorDetail)
		}
		results = append(results, r)
	}
	if len(failed) > 0 {
		return results, &singbox.StepError{Code: "path_check_failed", Detail: fmt.Sprint(failed)}
	}
	return results, nil
}

func (a *Agent) deploymentEvent(rev uint64, phase agentv1.DeploymentPhase, err error, probes []*agentv1.ProbeResult) *agentv1.AgentEnvelope {
	ev := &agentv1.DeploymentEvent{Revision: rev, Phase: phase, Result: agentv1.Result_RESULT_OK, Probes: probes}
	if err != nil {
		ev.Result = agentv1.Result_RESULT_FAILED
		var se *singbox.StepError
		if errors.As(err, &se) {
			ev.ErrorCode, ev.ErrorDetail, ev.RolledBackToLkg = se.Code, se.Detail, se.RolledBack
		} else {
			ev.ErrorCode, ev.ErrorDetail = "internal", err.Error()
		}
		a.Log.Warn("deployment step failed", "phase", phase, "revision", rev, "code", ev.ErrorCode, "detail", ev.ErrorDetail)
	} else {
		a.Log.Info("deployment step done", "phase", phase, "revision", rev)
	}
	if rel, _, _ := a.driver.Running(); rel != nil {
		ev.RunningRevision, ev.ConfigDigest = rel.Revision, rel.ConfigDigest
	}
	return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_Deployment{Deployment: ev}}
}

func (a *Agent) credentials(ctx context.Context, c *agentv1.CredentialChange) *agentv1.AgentEnvelope {
	start := time.Now()
	var err error
	switch c.Action {
	case agentv1.CredentialChange_ADD, agentv1.CredentialChange_RESUME:
		key := func(tag string) string { return credential(c.InboundCredentials, c.UserPsk, tag) }
		err = a.driver.SetUser(ctx, singbox.UserChange{Name: c.CredentialId, InboundTags: c.InboundTags, Key: key,
			Listeners: listenerUsers(c.ListenerUsers)})
	case agentv1.CredentialChange_REVOKE, agentv1.CredentialChange_SUSPEND:
		// The removal takes a final snapshot, deletes the user and closes
		// its open connections.
		err = a.driver.SetUser(ctx, singbox.UserChange{Name: c.CredentialId, InboundTags: c.InboundTags,
			Listeners: listenerUsers(c.ListenerUsers), Remove: true})
	default:
		err = errors.New("unknown action")
	}
	ack := &agentv1.EnforcementAck{CredentialId: c.CredentialId, Result: agentv1.Result_RESULT_OK, LatencyMs: time.Since(start).Milliseconds()}
	if err != nil {
		ack.Result, ack.ErrorDetail = agentv1.Result_RESULT_FAILED, err.Error()
	}
	return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_Enforcement{Enforcement: ack}}
}

func (a *Agent) nodeProbes(ctx context.Context, p *agentv1.ProbeConfig) *agentv1.AgentEnvelope {
	results := a.realityProbes(ctx, p.RealityTargets)
	if p.Host != nil {
		results = append(results, a.hostProbes(ctx, p.Host)...)
	}
	for _, pp := range p.Ports {
		results = append(results, a.portProbe(pp))
	}
	for _, n := range p.Nodes {
		var r probe.NodeResult
		switch n.Kind {
		case "socks":
			r = probe.SOCKS5(ctx, n.Address, n.Username, n.Password, n.EchoUrl, a.ca, a.SourceAddress)
		case "http":
			r = probe.HTTPProxy(ctx, n.Address, n.Username, n.Password, n.EchoUrl, a.ca, a.SourceAddress)
		default:
			results = append(results, &agentv1.ProbeResult{TargetId: n.NodeId, Property: "tcp_connect", Result: agentv1.Result_RESULT_FAILED, ErrorDetail: "probe kind not supported: " + n.Kind, CheckedAt: timestamppb.Now()})
			continue
		}
		now := timestamppb.Now()
		results = append(results,
			result(n.NodeId, "tcp_connect", r.TCPConnect, "", now, 0),
			result(n.NodeId, "auth", r.Auth, "", now, 0),
		)
		if r.Auth == nil {
			results = append(results,
				result(n.NodeId, "egress_address", nil, r.EgressAddress, now, r.Latency.Milliseconds()),
				result(n.NodeId, "fixed_egress", r.FixedEgress, r.EgressAddress, now, 0),
			)
		}
		if n.Kind == "http" {
			// CONNECT carries TCP only.
			results = append(results, result(n.NodeId, "udp_relay", errors.New("an HTTP proxy carries TCP only"), "", now, 0))
		}
		if n.Kind == "socks" && r.Auth == nil && n.UdpEchoAddress != "" {
			u := probe.UDPRelay(ctx, n.Address, n.Username, n.Password, n.UdpEchoAddress, n.UdpToken, a.SourceAddress)
			res := result(n.NodeId, "udp_relay", u.Err, u.Value, timestamppb.Now(), 0)
			if u.Inconclusive {
				res.Result = agentv1.Result_RESULT_INCONCLUSIVE
			}
			results = append(results, res)
		}
		a.Log.Info("probed an external Node", "node", n.NodeId, "kind", n.Kind, "address", n.Address,
			"tcp_connect", r.TCPConnect == nil, "auth", r.Auth == nil, "egress", r.EgressAddress)
	}
	out := &agentv1.ProbeResults{Results: results}
	if p.Latency != nil {
		out.Latency = a.latencyProbes(ctx, p.Latency.Targets)
		port, on, err := a.latency.Status()
		out.LatencyResponder = &agentv1.LatencyResponderStatus{Port: port, Listening: on}
		if err != nil {
			out.LatencyResponder.ErrorDetail = err.Error()
		}
	}
	return &agentv1.AgentEnvelope{Body: &agentv1.AgentEnvelope_Probes{Probes: out}}
}

// latencyProbes times the round trips to other Hosts and to Nodes, a few
// at a time, from the source address as the engine dials them.
func (a *Agent) latencyProbes(ctx context.Context, targets []*agentv1.LatencyTarget) []*agentv1.LatencyResult {
	out := make([]*agentv1.LatencyResult, len(targets))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r := latency.Measure(ctx, latency.Target{Kind: t.Kind, Address: t.Address, Token: t.Token, Username: t.Username, Password: t.Password,
				TCPSamples: int(min(t.TcpSamples, 50)), UDPSamples: int(min(t.UdpSamples, 100))}, t.SourceAddress, a.SourceAddress)
			res := &agentv1.LatencyResult{TargetId: t.TargetId, Result: agentv1.Result_RESULT_OK, Family: r.Family,
				RttP50Us: r.Percentile(.5).Microseconds(), RttP95Us: r.Percentile(.95).Microseconds(),
				TcpSent: uint32(r.TCPSent), TcpOk: uint32(len(r.RTTs)), UdpSent: uint32(r.UDPSent), UdpReceived: uint32(r.UDPReceived),
				HandshakeUs: r.Handshake.Microseconds(), CheckedAt: timestamppb.Now()}
			if len(r.RTTs) > 0 {
				res.RttMinUs = r.RTTs[0].Microseconds()
			}
			if r.Err != nil {
				res.ErrorDetail = r.Err.Error()
				if len(r.RTTs) == 0 {
					res.Result = agentv1.Result_RESULT_FAILED
				}
			}
			out[i] = res
		}()
	}
	wg.Wait()
	return out
}

// hostProbes checks what this Host reaches as a route's exit: UDP to the
// echo endpoint, from the source address the engine dials from, and the
// echo endpoint over IPv6.
func (a *Agent) hostProbes(ctx context.Context, p *agentv1.HostProbe) []*agentv1.ProbeResult {
	var results []*agentv1.ProbeResult
	add := func(prop string, r probe.Reach) {
		res := result(p.HostId, prop, r.Err, r.Value, timestamppb.Now(), 0)
		if r.Err != nil && r.Inconclusive {
			res.Result = agentv1.Result_RESULT_INCONCLUSIVE
		}
		results = append(results, res)
	}
	if p.UdpEchoAddress != "" {
		add("udp_outbound", probe.UDPOutbound(ctx, p.UdpEchoAddress, p.UdpToken, a.SourceAddress))
	}
	if p.EchoUrl != "" {
		add("ipv6_egress", probe.IPv6Egress(ctx, p.EchoUrl, a.ca, nil))
	}
	// What IPv6 entries and links need: the stable address, and that it
	// reaches out unchanged and with large packets.
	stable, err := probe.StableIPv6()
	if err != nil {
		add("ipv6_address", probe.Reach{Err: err})
	} else {
		add("ipv6_address", probe.Reach{Value: stable.String()})
	}
	if p.EchoUrl != "" {
		add("ipv6_outbound", probe.IPv6Outbound(ctx, p.EchoUrl, a.ca, stable.Addr()))
	}
	a.Log.Info("checked this Host's reach as an exit", "results", len(results))
	return results
}

// realityProbes checks the sites of VLESS + REALITY entries, a few at a
// time, from this Host and its source address, as the engine dials them.
func (a *Agent) realityProbes(ctx context.Context, targets []*agentv1.RealityTargetProbe) []*agentv1.ProbeResult {
	out := make([][]*agentv1.ProbeResult, len(targets))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r := probe.Reality(ctx, probe.RealityTarget{ServerName: t.ServerName, Address: t.Address, UnrelatedNames: t.UnrelatedNames}, a.SourceAddress, nil)
			now := timestamppb.Now()
			id := t.TargetId
			out[i] = []*agentv1.ProbeResult{
				result(id, "tcp_connect", r.TCPConnect, strings.Join(r.Addresses, ","), now, 0),
				result(id, "tls13", r.TLS13, "", now, 0),
				result(id, "x25519", r.X25519, "", now, 0),
				result(id, "h2", r.H2, "", now, 0),
				result(id, "certificate", r.Certificate, "", now, 0),
				result(id, "shared_address", r.SharedAddress, strings.Join(r.SharedNames, ","), now, 0),
				result(id, "handshake", r.HandshakeError, "", now, r.Handshake.Milliseconds()),
			}
			a.Log.Info("checked a REALITY site", "server_name", t.ServerName, "address", t.Address, "fit", r.OK())
		}()
	}
	wg.Wait()
	var results []*agentv1.ProbeResult
	for _, rs := range out {
		results = append(results, rs...)
	}
	return results
}

func result(target, prop string, err error, value string, at *timestamppb.Timestamp, latency int64) *agentv1.ProbeResult {
	r := &agentv1.ProbeResult{TargetId: target, Property: prop, Result: agentv1.Result_RESULT_OK, Value: value, CheckedAt: at, LatencyMs: latency}
	if err != nil {
		r.Result, r.ErrorDetail = agentv1.Result_RESULT_FAILED, err.Error()
	}
	return r
}

// auditTakeover records how a take-over of a systemd service went.
func (a *Agent) auditTakeover(r singbox.TakeoverResult) {
	p := map[string]any{"unit": r.Unit, "revision": r.Revision, "ports": r.Ports}
	if r.Succeeded {
		p["kept_stopped"] = r.KeptStopped
		reason := "the release passed verification; the service stays stopped and can't start while Catboat listens on its ports"
		if !r.KeptStopped {
			reason = "the release passed verification; the service stays stopped, but the Agent could not keep it from being started again"
		}
		a.audit.Add("host.unit.takeover", "host", a.enr.HostID, "succeeded", reason, p)
		return
	}
	p["reason"] = r.Reason
	reason := "the service runs again: " + r.Reason
	if r.Error != "" {
		p["error"] = r.Error
		reason = "the service could not be started again: " + r.Reason
	}
	a.audit.Add("host.unit.takeover", "host", a.enr.HostID, "failed", reason, p)
}

// portProbe answers a PortProbe.
func (a *Agent) portProbe(p *agentv1.PortProbe) *agentv1.ProbeResult {
	r := &agentv1.ProbeResult{TargetId: p.PortId, Property: "port_free", CheckedAt: timestamppb.Now(), Result: agentv1.Result_RESULT_OK}
	if p.Proto != "tcp" && p.Proto != "udp" || p.Port == 0 || p.Port > 65535 {
		r.Result, r.ErrorDetail = agentv1.Result_RESULT_FAILED, "proto must be tcp or udp, and port 1-65535"
		return r
	}
	free, engine, holders := a.driver.ProbePort(p.Proto, p.Address, int(p.Port))
	switch {
	case engine:
		r.Value = "engine"
	case !free:
		r.Result, r.ErrorDetail = agentv1.Result_RESULT_FAILED, "the port is in use"
		var lines []string
		for _, h := range holders {
			lines = append(lines, h.String())
		}
		if len(lines) == 0 {
			lines = []string{"another process"}
		}
		r.Value = strings.Join(lines, "\n")
	}
	return r
}
