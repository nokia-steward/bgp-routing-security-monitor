package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"google.golang.org/grpc"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/flowspec"
)

// fakeGoBGP is a GoBGP gRPC server that only counts the paths it is given.
type fakeGoBGP struct {
	gobgpapi.UnimplementedGoBgpServiceServer
	mu            sync.Mutex
	adds, deletes int
}

func (g *fakeGoBGP) AddPath(context.Context, *gobgpapi.AddPathRequest) (*gobgpapi.AddPathResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.adds++
	return &gobgpapi.AddPathResponse{}, nil
}

func (g *fakeGoBGP) DeletePath(context.Context, *gobgpapi.DeletePathRequest) (*gobgpapi.DeletePathResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.deletes++
	return &gobgpapi.DeletePathResponse{}, nil
}

func (g *fakeGoBGP) counts() (adds, deletes int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.adds, g.deletes
}

func startGoBGP(t *testing.T) (*fakeGoBGP, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGoBGP{}
	srv := grpc.NewServer()
	gobgpapi.RegisterGoBgpServiceServer(srv, g)
	go srv.Serve(ln) //nolint:errcheck // ends with srv.Stop
	t.Cleanup(srv.Stop)
	return g, ln.Addr().String()
}

// approver is an approval webhook that records each request and answers what
// answer returns for it.
type approver struct {
	mu     sync.Mutex
	bodies []map[string]any
}

func startApprover(t *testing.T, answer func(body map[string]any) int) (*approver, string) {
	t.Helper()
	a := &approver{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("approval body %q: %v", raw, err)
		}
		a.mu.Lock()
		a.bodies = append(a.bodies, body)
		a.mu.Unlock()
		w.WriteHeader(answer(body))
	}))
	t.Cleanup(srv.Close)
	return a, srv.URL
}

func (a *approver) requests() []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]map[string]any(nil), a.bodies...)
}

const toggleKey = "192.0.2.0/24|drop"

func toggleRule(dryRun bool) *flowspec.FlowspecRule {
	r := &flowspec.FlowspecRule{
		Prefix: netip.MustParsePrefix("192.0.2.0/24"), Action: flowspec.FlowspecActionDrop,
		OriginASN: 64496, PeerAddr: netip.MustParseAddr("198.51.100.1"),
		InsertedAt: time.Now(), TTL: time.Hour, EventID: "event-1", DryRun: dryRun,
	}
	r.Key = r.CanonicalKey()
	return r
}

// flowspecAPI serves the Flowspec endpoints of one manager.
func flowspecAPI(t *testing.T, cfg flowspec.ManagerConfig) (*flowspec.Manager, *httptest.Server) {
	t.Helper()
	m, err := flowspec.NewManager(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewFlowspecHandler([]*flowspec.Manager{m}).RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return m, srv
}

// toggle posts a toggle and returns the status and the decoded answer.
func toggle(t *testing.T, srv *httptest.Server) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(srv.URL+fsRulesPrefix+url.PathEscape(toggleKey)+fsToggleSuffix, "application/json", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}

func listed(t *testing.T, srv *httptest.Server) []FlowspecRuleResponse {
	t.Helper()
	resp, err := http.Get(srv.URL + "/api/v1/flowspec/rules")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rules []FlowspecRuleResponse
	if err := json.NewDecoder(resp.Body).Decode(&rules); err != nil {
		t.Fatal(err)
	}
	return rules
}

// A dry-run rule goes live only once the approval webhook has approved that,
// told apart from the dry run's own approval by dry_run. Going back to
// dry-run needs no approval.
func TestToggleAsksForApproval(t *testing.T) {
	g, addr := startGoBGP(t)
	hook, hookURL := startApprover(t, func(map[string]any) int { return http.StatusNoContent })
	m, srv := flowspecAPI(t, flowspec.ManagerConfig{GoBGPAddress: addr, DryRun: true, ApprovalWebhook: hookURL})
	if err := m.Inject(context.Background(), toggleRule(true)); err != nil {
		t.Fatal(err)
	}

	if code, body := toggle(t, srv); code != http.StatusOK || body["dry_run"] != false {
		t.Fatalf("toggle to live: %d %v, want 200 and dry_run false", code, body)
	}
	reqs := hook.requests()
	if len(reqs) != 2 || reqs[0]["dry_run"] != true || reqs[1]["dry_run"] != false {
		t.Fatalf("approval requests %v, want one with dry_run true, then one with dry_run false", reqs)
	}
	if adds, deletes := g.counts(); adds != 1 || deletes != 0 {
		t.Errorf("GoBGP: %d adds, %d deletes, want 1 and 0", adds, deletes)
	}

	if code, body := toggle(t, srv); code != http.StatusOK || body["dry_run"] != true {
		t.Fatalf("toggle back: %d %v, want 200 and dry_run true", code, body)
	}
	if n := len(hook.requests()); n != 2 {
		t.Errorf("%d approval requests after the withdrawal, want still 2", n)
	}
	if adds, deletes := g.counts(); adds != 1 || deletes != 1 {
		t.Errorf("GoBGP: %d adds, %d deletes, want 1 and 1", adds, deletes)
	}
}

// A refused toggle leaves the rule in dry-run and out of GoBGP, and the
// answer says why.
func TestToggleRefusedStaysInDryRun(t *testing.T) {
	g, addr := startGoBGP(t)
	_, hookURL := startApprover(t, func(b map[string]any) int {
		if b["dry_run"] == true {
			return http.StatusOK
		}
		return http.StatusForbidden
	})
	m, srv := flowspecAPI(t, flowspec.ManagerConfig{GoBGPAddress: addr, DryRun: true, ApprovalWebhook: hookURL + "/?token=secret"})
	if err := m.Inject(context.Background(), toggleRule(true)); err != nil {
		t.Fatal(err)
	}
	code, body := toggle(t, srv)
	msg, _ := body["error"].(string)
	if code != http.StatusForbidden || !strings.Contains(msg, "denied by approval webhook") || !strings.Contains(msg, "403") {
		t.Errorf("refused toggle: %d %v, want 403 and the webhook's status", code, body)
	}
	if adds, _ := g.counts(); adds != 0 {
		t.Errorf("GoBGP got %d paths, want none", adds)
	}
	if rules := listed(t, srv); len(rules) != 1 || !rules[0].DryRun {
		t.Errorf("rules %+v, want the rule still in dry-run", rules)
	}
}

// A rule still waiting for its first approval cannot be toggled. If it could
// go live and the approver then refused it, it would leave the registry but
// stay in GoBGP, with nothing left to expire it.
func TestToggleWhileWaitingForApproval(t *testing.T) {
	g, addr := startGoBGP(t)
	asked, refuse := make(chan struct{}), make(chan struct{})
	var once sync.Once
	_, hookURL := startApprover(t, func(map[string]any) int {
		first := false
		once.Do(func() { first = true })
		if !first {
			return http.StatusOK
		}
		close(asked)
		<-refuse
		return http.StatusForbidden
	})
	m, srv := flowspecAPI(t, flowspec.ManagerConfig{GoBGPAddress: addr, DryRun: true, ApprovalWebhook: hookURL})
	injected := make(chan error, 1)
	go func() { injected <- m.Inject(context.Background(), toggleRule(true)) }()
	<-asked

	code, body := toggle(t, srv)
	close(refuse)
	if err := <-injected; err == nil {
		t.Error("the refused rule was injected")
	}
	if code != http.StatusConflict {
		t.Errorf("toggle while waiting: %d %v, want 409", code, body)
	}
	if adds, deletes := g.counts(); adds != deletes {
		t.Errorf("GoBGP: %d adds, %d deletes: the refused rule is still in GoBGP", adds, deletes)
	}
	if rules := listed(t, srv); len(rules) != 0 {
		t.Errorf("rules %+v, want none", rules)
	}
}

// Toggling a rule that is not there is a 404.
func TestToggleUnknownRule(t *testing.T) {
	_, srv := flowspecAPI(t, flowspec.ManagerConfig{DryRun: true})
	if code, body := toggle(t, srv); code != http.StatusNotFound {
		t.Errorf("unknown rule: %d %v, want 404", code, body)
	}
}
