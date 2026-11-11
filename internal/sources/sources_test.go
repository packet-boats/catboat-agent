// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package sources

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/packet-boats/catboat-agent/api/agent/v1"
)

const (
	phone  = "11111111-1111-1111-1111-111111111111"
	tablet = "22222222-2222-2222-2222-222222222222"
)

func newLog(t *testing.T, dir string) *Log {
	t.Helper()
	return &Log{Dir: dir, Log: slog.New(slog.DiscardHandler)}
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestTotals(t *testing.T) {
	dir := t.TempDir()
	l := newLog(t, dir)
	hour := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	at := func(min, sec int) time.Time {
		return hour.Add(time.Duration(min)*time.Minute + time.Duration(sec)*time.Second)
	}

	// A connection from an IPv4-mapped address in minute 3 that moves
	// bytes in minutes 3 and 10, and one from IPv6 in minute 4.
	l.Opened(phone, addr("::ffff:198.51.100.7"), at(3, 5))
	l.Moved(phone, addr("198.51.100.7"), 1000, at(3, 6))
	l.Moved(phone, addr("198.51.100.7"), 0, at(7, 0)) // nothing moved: not active
	l.Moved(phone, addr("198.51.100.7"), 500, at(10, 59))
	l.Opened(phone, addr("2001:db8::1"), at(4, 0))
	l.Opened("", addr("2001:db8::1"), at(4, 0))       // no key
	l.Opened(tablet, netip.Addr{}, at(4, 0))          // no address
	var none *Log                                     // a Host without the log
	none.Opened(phone, addr("2001:db8::1"), at(4, 0)) // records nothing
	none.Tick(at(5, 0))

	l.Tick(at(11, 0)) // the first tick queues what changed
	got := l.Pending(10)
	if len(got) != 2 {
		t.Fatalf("queued %+v", got)
	}
	v4, v6 := got[0], got[1]
	if v4.Source != "198.51.100.7" {
		v4, v6 = v6, v4
	}
	if v4.Credential != phone || !v4.Hour.Equal(hour) || v4.Connections != 1 || v4.Bytes != 1500 || v4.Minutes != 1<<3|1<<10 {
		t.Fatalf("IPv4 totals %+v", v4)
	}
	if v6.Source != "2001:db8::1" || v6.Connections != 1 || v6.Bytes != 0 || v6.Minutes != 1<<4 {
		t.Fatalf("IPv6 totals %+v", v6)
	}
	if v4.Seq == v6.Seq || min(v4.Seq, v6.Seq) != 1 {
		t.Fatalf("sequences %d, %d", v4.Seq, v6.Seq)
	}

	// Within queueEvery nothing more is queued; after it, the changed
	// total replaces the queued one with a new sequence number.
	l.Moved(phone, addr("198.51.100.7"), 100, at(12, 0))
	l.Tick(at(13, 0))
	if p := l.Pending(10); len(p) != 2 || p[0].Bytes+p[1].Bytes != 1500 {
		t.Fatalf("queued early: %+v", p)
	}
	l.Tick(at(16, 1))
	p := l.Pending(10)
	if len(p) != 2 || p[1].Source != "198.51.100.7" || p[1].Bytes != 1600 || p[1].Seq != 3 || p[1].Minutes != 1<<3|1<<10|1<<12 {
		t.Fatalf("after the change: %+v", p)
	}

	// Acknowledged records leave the queue; the totals stay for the hour.
	l.ack(2)
	if p := l.Pending(10); len(p) != 1 || p[0].Seq != 3 {
		t.Fatalf("after ack: %+v", p)
	}
	l.ack(3)

	// The next hour: a new record, and the hour's end queues the last
	// minutes of the previous one.
	l.Moved(phone, addr("198.51.100.7"), 7, at(59, 30))
	l.Opened(phone, addr("198.51.100.7"), at(60, 10))
	l.Tick(at(60, 20))
	p = l.Pending(10)
	if len(p) != 2 || p[0].Bytes != 1607 || !p[1].Hour.Equal(hour.Add(time.Hour)) || p[1].Connections != 1 || p[1].Minutes != 1 {
		t.Fatalf("at the hour: %+v", p)
	}

	// The file has the totals and the queue: a restart goes on from them.
	l2 := newLog(t, dir)
	l2.Moved(phone, addr("198.51.100.7"), 3, at(61, 0))
	l2.Tick(at(61, 5))
	p = l2.Pending(10)
	if len(p) != 2 || p[1].Bytes != 3 || p[1].Connections != 1 || p[1].Minutes != 1|1<<1 || p[1].Seq != 6 {
		t.Fatalf("after a restart: %+v", p)
	}
	// Two hours on, the first hour's totals are gone: bytes then would
	// start it again from zero.
	l2.Tick(at(125, 0))
	l2.mu.Lock()
	n := len(l2.f.Totals)
	l2.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d totals kept, want only the previous hour's", n)
	}
}

// A new source is queued within a minute; more of a known one waits for
// queueEvery.
func TestNewSourceSooner(t *testing.T) {
	l := newLog(t, t.TempDir())
	hour := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	at := func(min, sec int) time.Time {
		return hour.Add(time.Duration(min)*time.Minute + time.Duration(sec)*time.Second)
	}
	l.Opened(phone, addr("198.51.100.7"), at(1, 0))
	l.Tick(at(1, 10))
	l.Moved(phone, addr("198.51.100.7"), 5, at(1, 20))
	l.Opened(phone, addr("203.0.113.9"), at(1, 30))
	l.Tick(at(1, 50))
	if p := l.Pending(10); len(p) != 1 || p[0].Bytes != 0 {
		t.Fatalf("queued again within a minute: %+v", p)
	}
	l.Tick(at(2, 15))
	if p := l.Pending(10); len(p) != 2 || p[0].Bytes != 5 || p[1].Source != "203.0.113.9" {
		t.Fatalf("a new source a minute on: %+v", p)
	}
	l.Moved(phone, addr("203.0.113.9"), 9, at(3, 0))
	l.Tick(at(4, 0))
	if p := l.Pending(10); len(p) != 2 || p[1].Bytes != 0 {
		t.Fatalf("more of a known source queued before queueEvery: %+v", p)
	}
}

func TestLimits(t *testing.T) {
	l := newLog(t, t.TempDir())
	hour := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	for i := range MaxPerHour + 6 {
		l.Opened(phone, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), hour.Add(time.Minute))
	}
	l.Opened(tablet, addr("203.0.113.5"), hour.Add(time.Minute))
	l.Tick(hour.Add(2 * time.Minute))
	per := map[string]int{}
	for _, r := range l.Pending(1000) {
		per[r.Credential]++
	}
	if per[phone] != MaxPerHour || per[tablet] != 1 {
		t.Fatalf("recorded %v", per)
	}
	// Queued hours older than maxAge go at the next queueing.
	l.Opened(tablet, addr("203.0.113.5"), hour.Add(maxAge))
	l.Tick(hour.Add(maxAge + 2*time.Hour))
	for _, r := range l.Pending(1000) {
		if r.Hour.Equal(hour) {
			t.Fatalf("an old record stayed: %+v", r)
		}
	}
	// A closed log doesn't write its file.
	dir := t.TempDir()
	c := newLog(t, dir)
	c.Close()
	c.Opened(phone, addr("198.51.100.1"), hour)
	c.Tick(hour.Add(time.Minute))
	if p := newLog(t, dir).Pending(10); len(p) != 0 {
		t.Fatalf("a closed log wrote %+v", p)
	}
}

// controlPlane takes device sources and records them; with refuse, it
// stores nothing and fails the stream, as a database outage would.
type controlPlane struct {
	agentv1.UnimplementedAgentControlServer
	mu     sync.Mutex
	got    []*agentv1.DeviceSourceHour
	refuse bool
}

func (c *controlPlane) ReportDeviceSources(st agentv1.AgentControl_ReportDeviceSourcesServer) error {
	for {
		b, err := st.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		c.mu.Lock()
		refuse := c.refuse
		var through uint64
		if !refuse {
			for _, h := range b.Hours {
				c.got = append(c.got, h)
				through = max(through, h.Sequence)
			}
		}
		c.mu.Unlock()
		if refuse {
			return status.Error(codes.Unavailable, "not stored")
		}
		if err := st.Send(&agentv1.DeviceSourceAck{AckedThroughSequence: through}); err != nil {
			return err
		}
	}
}

func dial(t *testing.T, srv agentv1.AgentControlServer) agentv1.AgentControlClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	g := grpc.NewServer()
	agentv1.RegisterAgentControlServer(g, srv)
	go g.Serve(lis)
	t.Cleanup(g.Stop)
	cc, err := grpc.NewClient("passthrough:///bufnet", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return agentv1.NewAgentControlClient(cc)
}

func TestReport(t *testing.T) {
	l := newLog(t, t.TempDir())
	hour := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	for i := range 3 {
		l.Opened(phone, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), hour.Add(time.Duration(i)*time.Minute))
	}
	l.Tick(hour.Add(5 * time.Minute))

	// A failed batch stays queued.
	cp := &controlPlane{refuse: true}
	client := dial(t, cp)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := l.Report(ctx, client); status.Code(err) != codes.Unavailable {
		t.Fatalf("refused stream: %v", err)
	}
	if n := len(l.Pending(10)); n != 3 {
		t.Fatalf("%d queued after a refused batch, want 3", n)
	}

	cp.mu.Lock()
	cp.refuse = false
	cp.mu.Unlock()
	rctx, rcancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- l.Report(rctx, client) }()
	waitFor(t, func() bool { return len(l.Pending(10)) == 0 })
	// A record queued while the stream is open goes at once.
	l.Opened(tablet, addr("2001:db8::7"), hour.Add(20*time.Minute))
	l.Tick(hour.Add(21 * time.Minute))
	waitFor(t, func() bool { return len(l.Pending(10)) == 0 })
	rcancel()
	<-done
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.got) != 4 || cp.got[3].CredentialId != tablet || cp.got[3].Source != "2001:db8::7" || cp.got[3].ActiveMinutes != 1<<20 ||
		!cp.got[3].Hour.AsTime().Equal(hour) || cp.got[3].Connections != 1 {
		t.Fatalf("received %v", cp.got)
	}
}

func TestReportToAnOlderControlPlane(t *testing.T) {
	old := unimplementedWait
	unimplementedWait = 50 * time.Millisecond
	t.Cleanup(func() { unimplementedWait = old })
	l := newLog(t, t.TempDir())
	hour := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	l.Opened(phone, addr("198.51.100.1"), hour)
	l.Tick(hour.Add(time.Minute))
	client := dial(t, &agentv1.UnimplementedAgentControlServer{})
	start := time.Now()
	err := l.Report(context.Background(), client)
	if status.Code(err) != codes.Unimplemented || time.Since(start) < unimplementedWait {
		t.Fatalf("got %v after %v; want Unimplemented after waiting", err, time.Since(start))
	}
	if n := len(l.Pending(10)); n != 1 {
		t.Fatalf("%d queued, want the record kept", n)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}
