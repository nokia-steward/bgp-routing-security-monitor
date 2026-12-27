package flowspec

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"google.golang.org/grpc"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// fakeGoBGP counts the paths added and deleted. The other methods of the
// client are not called.
type fakeGoBGP struct {
	api.GoBgpServiceClient
	mu            sync.Mutex
	adds, deletes int
	err           error                           // AddPath's and DeletePath's answer
	onAdd         func(ctx context.Context) error // called by AddPath once it has the path, if set
	onDelete      func()                          // called by DeletePath, if set
}

func (g *fakeGoBGP) AddPath(ctx context.Context, _ *api.AddPathRequest, _ ...grpc.CallOption) (*api.AddPathResponse, error) {
	g.mu.Lock()
	g.adds++
	g.mu.Unlock()
	if g.onAdd != nil {
		if err := g.onAdd(ctx); err != nil {
			return nil, err
		}
	}
	return &api.AddPathResponse{}, g.err
}

// DeletePath answers a caller that has gone with its context's error, as gRPC
// does.
func (g *fakeGoBGP) DeletePath(ctx context.Context, _ *api.DeletePathRequest, _ ...grpc.CallOption) (*api.DeletePathResponse, error) {
	if g.onDelete != nil {
		g.onDelete()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.deletes++
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &api.DeletePathResponse{}, g.err
}

func (g *fakeGoBGP) check(t *testing.T, adds, deletes int) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.adds != adds || g.deletes != deletes {
		t.Errorf("GoBGP: %d adds, %d deletes, want %d and %d", g.adds, g.deletes, adds, deletes)
	}
}

// approvalManager is a Manager with a fake GoBGP whose approval webhook is
// answer.
func approvalManager(t *testing.T, cfg ManagerConfig, answer http.HandlerFunc) (*Manager, *fakeGoBGP) {
	t.Helper()
	srv := httptest.NewServer(answer)
	t.Cleanup(srv.Close)
	cfg.ApprovalWebhook = srv.URL + "/approve?token=secret"
	m, err := NewManager(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGoBGP{}
	m.gobgp = g
	return m, g
}

func answerStatus(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

// noAnswer holds a request until the client gives up on it.
func noAnswer(_ http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body) //nolint:errcheck // the server only sees the client leave once the body is read
	<-r.Context().Done()
}

func locRIBRule() *FlowspecRule {
	r := makeRule("192.0.2.0/24", FlowspecActionDrop, time.Hour)
	r.OriginASN = 64496
	r.Router = netip.MustParseAddr("198.51.100.1")
	r.PeerAddr = netip.IPv4Unspecified() // a Loc-RIB route has no peer
	r.RIB = types.LocRIB
	return r
}

// The approver gets the whole rule, with the router and the RIB it was seen
// in, and whether its approval injects it. Until it answers, the rule is
// listed as dry-run.
func TestApprovalBody(t *testing.T) {
	for _, dryRun := range []bool{true, false} {
		bodies := make(chan map[string]any, 1)
		var m *Manager
		m, g := approvalManager(t, ManagerConfig{DryRun: dryRun}, func(_ http.ResponseWriter, r *http.Request) {
			var b map[string]any
			if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
				t.Error(err)
			}
			if rules := m.ActiveRules(); len(rules) != 1 || !rules[0].DryRun {
				t.Errorf("dry-run %v: rules %+v while waiting for approval, want one in dry-run", dryRun, rules)
			}
			bodies <- b
		})
		if err := m.Inject(context.Background(), locRIBRule()); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{
			"key": "192.0.2.0/24|drop", "prefix": "192.0.2.0/24", "origin_asn": float64(64496),
			"router_id": "198.51.100.1", "peer_addr": "0.0.0.0", "rib": "loc-rib",
			"action": "drop", "dry_run": dryRun, "event_id": "test-event",
		}
		if got := <-bodies; !maps.Equal(got, want) {
			t.Errorf("dry-run %v: body %v, want %v", dryRun, got, want)
		}
		if got := m.GetRule("192.0.2.0/24|drop"); got == nil || got.DryRun != dryRun {
			t.Errorf("dry-run %v: rule %+v", dryRun, got)
		}
		if dryRun {
			g.check(t, 0, 0)
		} else {
			g.check(t, 1, 0)
		}
	}
}

// Without an approval, a new rule is dropped and a dry-run rule stays in
// dry-run; neither reaches GoBGP. The error gives the reason, but not the
// webhook's URL, which may contain a token.
func TestNotApproved(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answer  http.HandlerFunc
		timeout time.Duration // 0: the default, long enough for a slow machine
		reason  string
	}{
		{"refused", answerStatus(http.StatusForbidden), 0, "status 403"},
		{"server error", answerStatus(http.StatusInternalServerError), 0, "status 500"},
		{"no answer", noAnswer, 50 * time.Millisecond, "no answer within 50ms"},
		{"broken connection", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, 0, "EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if !errors.Is(err, ErrApprovalDenied) || !strings.Contains(err.Error(), tc.reason) {
					t.Errorf("error %v, want ErrApprovalDenied with %q", err, tc.reason)
				}
				if err != nil && (strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "http://")) {
					t.Errorf("error %q shows the webhook's URL", err)
				}
			}
			m, g := approvalManager(t, ManagerConfig{ApprovalTimeout: tc.timeout}, tc.answer)

			check(m.Inject(context.Background(), locRIBRule()))
			if rules := m.ActiveRules(); len(rules) != 0 {
				t.Errorf("rules %+v after a rejected injection, want none", rules)
			}

			key := settled(m, true)
			_, err := m.Toggle(context.Background(), key)
			check(err)
			if got := m.GetRule(key); got == nil || !got.DryRun {
				t.Errorf("rule %+v after a rejected toggle, want it in dry-run", got)
			}
			g.check(t, 0, 0)

			// The rule is not left held: it can be toggled again.
			m.cfg.ApprovalWebhook = ""
			if got, err := m.Toggle(context.Background(), key); err != nil || got.DryRun {
				t.Errorf("toggle after a rejected one: %+v, %v", got, err)
			}
			g.check(t, 1, 0)
		})
	}
}

// settled puts a rule in m's registry without asking for its approval.
func settled(m *Manager, dryRun bool) (key string) {
	r := locRIBRule()
	m.registry.Add(r)
	m.registry.Settle(r.CanonicalKey(), dryRun)
	return r.CanonicalKey()
}

// expire makes the rule under key in m's registry an expired one. Tests do not
// wait for a short TTL: on a slow machine, it ends too early.
func expire(m *Manager, key string) {
	m.registry.mu.Lock()
	defer m.registry.mu.Unlock()
	r := &m.registry.rules[key].rule
	r.InsertedAt = time.Now().Add(-2 * r.TTL)
}

// Withdrawing a live rule needs no approval, whatever state the approver is in.
func TestToggleToDryRunNeedsNoApproval(t *testing.T) {
	m, g := approvalManager(t, ManagerConfig{}, func(http.ResponseWriter, *http.Request) {
		t.Error("the approval webhook was called")
	})
	got, err := m.Toggle(context.Background(), settled(m, false))
	if err != nil || !got.DryRun {
		t.Errorf("toggle to dry-run: %+v, %v", got, err)
	}
	g.check(t, 0, 1)
}

// While a toggle waits for its approval, the rule is still listed as dry-run,
// and a second toggle neither asks again nor injects it twice.
func TestToggleOnceAtATime(t *testing.T) {
	asked, approve := make(chan struct{}), make(chan struct{})
	m, g := approvalManager(t, ManagerConfig{}, func(http.ResponseWriter, *http.Request) {
		asked <- struct{}{}
		<-approve
	})
	key := settled(m, true)
	done := make(chan error, 1)
	go func() {
		_, err := m.Toggle(context.Background(), key)
		done <- err
	}()
	<-asked
	if _, err := m.Toggle(context.Background(), key); !errors.Is(err, ErrBusy) {
		t.Errorf("second toggle: %v, want ErrBusy", err)
	}
	if rules := m.ActiveRules(); len(rules) != 1 || !rules[0].DryRun {
		t.Errorf("rules %+v while waiting for approval, want one in dry-run", rules)
	}
	if err := m.Inject(context.Background(), locRIBRule()); !errors.Is(err, ErrDuplicate) {
		t.Errorf("same rule injected while waiting: %v, want ErrDuplicate", err)
	}
	g.check(t, 0, 0)
	close(approve)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := m.GetRule(key); got.DryRun {
		t.Error("the approved rule is still in dry-run")
	}
	g.check(t, 1, 0)
}

// A rule that expires while it waits for approval is not injected, and is
// reaped once the wait is over, not during it.
func TestRuleExpiresWhileWaitingForApproval(t *testing.T) {
	asked, approve := make(chan struct{}), make(chan struct{})
	m, g := approvalManager(t, ManagerConfig{}, func(http.ResponseWriter, *http.Request) {
		asked <- struct{}{}
		<-approve
	})
	rule := locRIBRule()
	rule.TTL = time.Second // long enough to ask for the approval first
	done := make(chan error, 1)
	m.registry.Add(rule)
	m.registry.Settle(rule.CanonicalKey(), true)
	go func() {
		_, err := m.Toggle(context.Background(), rule.CanonicalKey())
		done <- err
	}()
	select {
	case <-asked:
	case err := <-done:
		t.Fatalf("toggle: %v before the approval was asked for", err)
	}
	for !rule.Expired() {
		time.Sleep(time.Millisecond)
	}
	m.runReaperTick(context.Background())
	if m.GetRule(rule.CanonicalKey()) == nil {
		t.Error("the rule was reaped while it waited for approval")
	}
	close(approve)
	if err := <-done; !errors.Is(err, ErrExpired) {
		t.Errorf("toggle: %v, want ErrExpired", err)
	}
	g.check(t, 0, 0)
	m.runReaperTick(context.Background())
	if got := m.GetRule(rule.CanonicalKey()); got != nil {
		t.Errorf("rule %+v after the wait, want it reaped", got)
	}
}

// Nobody is asked to approve a rule that has already expired.
func TestToggleExpiredRule(t *testing.T) {
	m, g := approvalManager(t, ManagerConfig{}, func(http.ResponseWriter, *http.Request) {
		t.Error("the approval webhook was called")
	})
	key := settled(m, true)
	expire(m, key)
	if _, err := m.Toggle(context.Background(), key); !errors.Is(err, ErrExpired) {
		t.Errorf("toggle: %v, want ErrExpired", err)
	}
	g.check(t, 0, 0)
}

// An address that is not set is sent empty, not as "invalid IP".
func TestApprovalBodyWithoutAddresses(t *testing.T) {
	var body map[string]any
	m, _ := approvalManager(t, ManagerConfig{DryRun: true}, func(_ http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
	})
	rule := locRIBRule()
	rule.Router, rule.PeerAddr = netip.Addr{}, netip.Addr{}
	if err := m.Inject(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
	if body["router_id"] != "" || body["peer_addr"] != "" {
		t.Errorf("router_id %q, peer_addr %q, want both empty", body["router_id"], body["peer_addr"])
	}
}

// A client that goes away while its toggle waits cancels it.
func TestToggleCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	m, g := approvalManager(t, ManagerConfig{}, func(w http.ResponseWriter, r *http.Request) {
		cancel()
		noAnswer(w, r)
	})
	key := settled(m, true)
	if _, err := m.Toggle(ctx, key); !errors.Is(err, context.Canceled) {
		t.Errorf("toggle: %v, want context.Canceled", err)
	}
	if got := m.GetRule(key); got == nil || !got.DryRun {
		t.Errorf("rule %+v, want it in dry-run", got)
	}
	g.check(t, 0, 0)
}

// Once GoBGP is asked to change a rule, a client that goes away no longer stops
// it: the registry says what GoBGP has, in both directions.
func TestClientLeavesDuringGoBGPCall(t *testing.T) {
	for _, dryRun := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		m, g := approvalManager(t, ManagerConfig{}, answerStatus(http.StatusOK))
		g.onAdd = func(ctx context.Context) error { cancel(); return ctx.Err() }
		g.onDelete = cancel
		key := settled(m, dryRun)
		if got, err := m.Toggle(ctx, key); err != nil || got.DryRun == dryRun {
			t.Errorf("dry-run %v: toggle: %+v, %v", dryRun, got, err)
		}
		if got := m.GetRule(key); got == nil || got.DryRun == dryRun {
			t.Errorf("dry-run %v: rule %+v, want it toggled", dryRun, got)
		}
		if dryRun {
			g.check(t, 1, 0)
		} else {
			g.check(t, 0, 1)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	m, g := approvalManager(t, ManagerConfig{}, answerStatus(http.StatusOK))
	g.onAdd = func(ctx context.Context) error { cancel(); return ctx.Err() }
	if err := m.Inject(ctx, locRIBRule()); err != nil {
		t.Errorf("Inject: %v", err)
	}
	if rules := m.ActiveRules(); len(rules) != 1 || rules[0].DryRun {
		t.Errorf("rules %+v, want one live", rules)
	}
	g.check(t, 1, 0)
}

// Nothing is injected for a caller that is gone before GoBGP is asked, as at
// shutdown.
func TestCallerGoneBeforeGoBGPCall(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m, g := approvalManager(t, ManagerConfig{}, nil)
	m.cfg.ApprovalWebhook = ""
	if err := m.Inject(ctx, locRIBRule()); !errors.Is(err, context.Canceled) {
		t.Errorf("Inject: %v, want context.Canceled", err)
	}
	g.check(t, 0, 0)
}

// GoBGP can have a rule although AddPath failed. The rule is withdrawn, as it is
// then in dry-run, or in no registry at all.
func TestFailedInjectionIsWithdrawn(t *testing.T) {
	// GoBGP takes the rule but does not answer.
	hang := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }

	m, g := approvalManager(t, ManagerConfig{}, answerStatus(http.StatusOK))
	m.gobgpTimeout, g.onAdd = 20*time.Millisecond, hang
	if err := m.Inject(context.Background(), locRIBRule()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Inject: %v, want context.DeadlineExceeded", err)
	}
	if rules := m.ActiveRules(); len(rules) != 0 {
		t.Errorf("rules %+v, want none", rules)
	}
	g.check(t, 1, 1)

	key := settled(m, true)
	if _, err := m.Toggle(context.Background(), key); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("toggle: %v, want context.DeadlineExceeded", err)
	}
	if got := m.GetRule(key); got == nil || !got.DryRun {
		t.Errorf("rule %+v, want it in dry-run", got)
	}
	g.check(t, 2, 2)
}

// If that withdrawal fails too, the reaper withdraws the rule when it expires,
// although it is in dry-run.
func TestReaperWithdrawsDryRunRule(t *testing.T) {
	m, g := approvalManager(t, ManagerConfig{}, answerStatus(http.StatusOK))
	g.err = errors.New("connection lost")
	key := settled(m, true)
	if _, err := m.Toggle(context.Background(), key); !errors.Is(err, g.err) {
		t.Errorf("toggle: %v, want GoBGP's error", err)
	}
	g.check(t, 1, 1)
	g.err = nil
	expire(m, key)
	m.runReaperTick(context.Background())
	g.check(t, 1, 2)
}

// With no GoBGP to inject into, a rule cannot go live, so nobody is asked to
// approve it. A live rule used to crash RAVEN here.
func TestNoGoBGPClient(t *testing.T) {
	m, _ := approvalManager(t, ManagerConfig{}, func(http.ResponseWriter, *http.Request) {
		t.Error("the approval webhook was called")
	})
	m.gobgp = nil
	if err := m.Inject(context.Background(), locRIBRule()); !errors.Is(err, ErrNilClient) {
		t.Errorf("Inject: %v, want ErrNilClient", err)
	}
	if rules := m.ActiveRules(); len(rules) != 0 {
		t.Errorf("rules %+v, want none", rules)
	}
	if _, err := m.Toggle(context.Background(), settled(m, true)); !errors.Is(err, ErrNilClient) {
		t.Errorf("Toggle: %v, want ErrNilClient", err)
	}
}

// When GoBGP refuses a change, the rule keeps the state it had.
func TestToggleGoBGPError(t *testing.T) {
	for _, dryRun := range []bool{true, false} {
		m, g := approvalManager(t, ManagerConfig{}, answerStatus(http.StatusOK))
		g.err = errors.New("gobgp is down")
		key := settled(m, dryRun)
		if _, err := m.Toggle(context.Background(), key); !errors.Is(err, g.err) {
			t.Errorf("dry-run %v: toggle: %v, want GoBGP's error", dryRun, err)
		}
		if got := m.GetRule(key); got == nil || got.DryRun != dryRun {
			t.Errorf("dry-run %v: rule %+v, want it unchanged", dryRun, got)
		}
	}
}

// expiredLiveRule injects a rule and makes it expire. The reaper has not seen
// it yet, so it is still in GoBGP.
func expiredLiveRule(t *testing.T, m *Manager) *FlowspecRule {
	t.Helper()
	r := locRIBRule()
	if err := m.Inject(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	expire(m, r.CanonicalKey())
	return r
}

// An expired rule is withdrawn from GoBGP before a new one for the same key
// asks for approval: if that one is refused, nothing is left to withdraw it.
func TestRefusedRuleDoesNotStrandTheExpiredOne(t *testing.T) {
	status := http.StatusOK
	m, g := approvalManager(t, ManagerConfig{}, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
	expiredLiveRule(t, m)
	status = http.StatusForbidden
	if err := m.Inject(context.Background(), locRIBRule()); !errors.Is(err, ErrApprovalDenied) {
		t.Errorf("Inject: %v, want ErrApprovalDenied", err)
	}
	g.check(t, 1, 1)
}

// While the reaper withdraws an expired rule, a new one for the same key is
// refused: the reaper would remove it from the registry, and nothing would
// expire it in GoBGP.
func TestInjectDuringReaping(t *testing.T) {
	m, g := approvalManager(t, ManagerConfig{}, answerStatus(http.StatusOK))
	r := expiredLiveRule(t, m)
	g.onDelete = func() {
		if err := m.Inject(context.Background(), locRIBRule()); !errors.Is(err, ErrDuplicate) {
			t.Errorf("Inject during the withdrawal: %v, want ErrDuplicate", err)
		}
	}
	m.runReaperTick(context.Background())
	g.check(t, 1, 1)
	if err := m.Inject(context.Background(), locRIBRule()); err != nil {
		t.Errorf("Inject after it: %v", err)
	}
	if m.GetRule(r.CanonicalKey()) == nil {
		t.Error("the new rule is not in the registry")
	}
	g.check(t, 2, 1)
}
