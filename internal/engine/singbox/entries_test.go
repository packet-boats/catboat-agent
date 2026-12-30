package singbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// ssmStub answers for the engine's user API of several inbounds, each under
// its own path. An inbound in broken answers every request with an error;
// one in refuses doesn't take that key.
type ssmStub struct {
	mu      sync.Mutex
	users   map[string]map[string]string // path -> user -> key
	broken  map[string]bool
	refuses string
}

func (s *ssmStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, rest, _ := strings.Cut(r.URL.Path, "/server/v1/")
	if s.broken[path] {
		http.Error(w, "inbound is stuck", http.StatusInternalServerError)
		return
	}
	set := s.users[path]
	name := strings.TrimPrefix(strings.TrimPrefix(rest, "users"), "/")
	switch r.Method {
	case http.MethodGet:
		var us []SSMUser
		for n, k := range set {
			us = append(us, SSMUser{Username: n, UPSK: k})
		}
		json.NewEncoder(w).Encode(map[string]any{"users": us})
	case http.MethodPost:
		var u SSMUser
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &u)
		if u.UPSK == s.refuses {
			http.Error(w, "bad key", http.StatusBadRequest)
			return
		}
		set[u.Username] = u.UPSK
		w.WriteHeader(http.StatusCreated)
	case http.MethodDelete:
		delete(set, name)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *ssmStub) has(path string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.users[path])
}

// entriesDriver runs n entries, each with the devices kept and revoked, on
// a stub of the engine.
func entriesDriver(t *testing.T, n int) (*Driver, *ssmStub, []string) {
	stub := &ssmStub{users: map[string]map[string]string{}, broken: map[string]bool{}, refuses: "bad"}
	srv := httptest.NewServer(stub)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	d := &Driver{StateDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	rel := &Release{Revision: 1}
	var tags []string
	all := map[string]map[string]string{}
	for i := range n {
		tag := fmt.Sprintf("in-%d", i)
		tags = append(tags, tag)
		users := map[string]string{"kept": "k1", "revoked": "k2"}
		stub.users["/"+tag] = maps.Clone(users)
		all[tag] = users
		rel.ManagedInbounds = append(rel.ManagedInbounds, ManagedInbound{InboundTag: tag, SSMPort: uint32(port), SSMPath: "/" + tag, Users: users})
	}
	d.running = rel
	if err := d.saveUsers(all); err != nil {
		t.Fatal(err)
	}
	return d, stub, tags
}

// An entry that fails doesn't keep the others from their users, whatever
// their order: a revoked device leaves all it can leave at once. The error
// names the entry, so that the list isn't taken for applied, and the next
// one puts it right. What an engine start adds again has neither the
// revoked device nor a key the engine refused.
func TestSyncUsersGoesOnAfterAnEntryThatFails(t *testing.T) {
	ctx := context.Background()
	d, stub, tags := entriesDriver(t, 4)
	want := map[string]map[string]string{}
	for _, tag := range tags {
		want[tag] = map[string]string{"kept": "k1", "new": "k3"}
	}
	want["in-2"]["new"] = "bad"
	stub.broken["/in-0"] = true

	err := d.SyncUsers(ctx, want)
	if err == nil || !strings.Contains(err.Error(), "in-0: ") || !strings.Contains(err.Error(), "in-2: ") {
		t.Errorf("the error should name in-0 and in-2: %v", err)
	}
	saved, serr := d.loadUsers()
	if serr != nil {
		t.Fatal(serr)
	}
	kept, all := map[string]string{"kept": "k1"}, map[string]string{"kept": "k1", "new": "k3"}
	for tag, now := range map[string]map[string]string{"in-0": {"kept": "k1", "revoked": "k2"}, "in-1": all, "in-2": kept, "in-3": all} {
		if got := stub.has("/" + tag); !maps.Equal(got, now) {
			t.Errorf("%s has %v, want %v", tag, got, now)
		}
		if tag == "in-0" {
			now = kept
		}
		if !maps.Equal(saved[tag], now) {
			t.Errorf("%s is remembered with %v, want %v", tag, saved[tag], now)
		}
	}

	stub.mu.Lock()
	stub.broken, stub.refuses = nil, ""
	stub.mu.Unlock()
	if err := d.SyncUsers(ctx, want); err != nil {
		t.Fatal(err)
	}
	for _, tag := range tags {
		if got := stub.has("/" + tag); !maps.Equal(got, want[tag]) {
			t.Errorf("%s has %v after the next list, want %v", tag, got, want[tag])
		}
	}
}

// blockRevoked is a local policy that blocks one device, as when it expired
// or its quota ran out.
type blockRevoked struct{ noHooks }

func (blockRevoked) Effective(_ ManagedInbound, u map[string]string) (map[string]string, map[string]string) {
	u = maps.Clone(u)
	delete(u, "revoked")
	return u, nil
}

// The same holds for the Agent's own policy.
func TestResyncGoesOnAfterAnEntryThatFails(t *testing.T) {
	d, stub, tags := entriesDriver(t, 3)
	d.Hooks = blockRevoked{}
	stub.broken["/in-0"] = true
	if err := d.Resync(context.Background()); err == nil || !strings.Contains(err.Error(), "in-0") {
		t.Errorf("the error should name in-0: %v", err)
	}
	for _, tag := range tags[1:] {
		if got := stub.has("/" + tag); len(got) != 1 || got["kept"] == "" {
			t.Errorf("%s has %v, want the device that isn't blocked", tag, got)
		}
	}
}
