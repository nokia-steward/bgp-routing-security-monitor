package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/explain"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/aspa"
)

type oneCache []rtr.CacheInfo

func (c oneCache) Caches() []rtr.CacheInfo { return c }

// leakResponse is the lab's route leak explained against one cache.
func leakResponse(t *testing.T) explain.Response {
	t.Helper()
	vs, as := store.NewVRPStore(), store.NewASPAStore()
	o, _ := vs.NewOwner()
	vs.AddVRPFrom(o, types.VRP{Prefix: netip.MustParsePrefix("145.102.0.0/16"), ASN: 1103, MaxLength: 24})
	vs.AddVRPFrom(o, types.VRP{Prefix: netip.MustParsePrefix("145.102.136.0/22"), ASN: 1199, MaxLength: 22})
	vs.RebuildIndex()
	as.Announce(o, 1199, []uint32{1103})
	engine := validation.NewEngine(vs, as, aspa.NewSelector("upstream", nil), routetable.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	path := []uint32{65001, 65000, 1199}
	r := &types.Route{Router: netip.MustParseAddr("172.20.20.2"), PeerAddr: netip.MustParseAddr("10.0.0.1"), PeerASN: 65000,
		LocalASN: 65001, RIBType: types.AdjRIBInPre, Prefix: netip.MustParsePrefix("145.102.136.0/22"),
		NextHop: netip.MustParseAddr("10.0.0.1"), Timestamp: time.Date(2026, 12, 2, 19, 19, 5, 0, time.UTC),
		ASPath: path, ASPathRaw: []types.ASSegment{{Type: types.ASSegmentSequence, ASNs: path}}}
	engine.ValidateRoute(r)
	changed := time.Date(2026, 12, 2, 19, 18, 37, 488109681, time.UTC)
	b := &explain.Builder{Engine: engine, ASPA: as, Caches: oneCache{{ID: "localhost:3323", Owner: o, Serial: 7,
		LastSerialChange: changed, ProtocolVersion: 2}}}
	now := time.Date(2026, 12, 2, 19, 19, 13, 862181964, time.UTC)
	return explain.Response{SchemaVersion: 1, EvaluatedAt: now, Routes: []explain.Explanation{b.Explain(r, "edge", now)}}
}

func TestRenderExplain(t *testing.T) {
	var buf bytes.Buffer
	renderExplain(&buf, leakResponse(t))
	out := buf.String()
	for _, want := range []string{
		"145.102.136.0/22   peer 10.0.0.1 (AS65000)   router edge (172.20.20.2)   adj-rib-in-pre",
		"AS_PATH 65001 65000 1199   origin AS1199   next hop 10.0.0.1   received 2026-12-02T19:19:05Z",
		"evaluated 2026-12-02T19:19:13.862181964Z against current RPKI data; matches the stored annotation",
		"POSTURE  path-suspect      row 4: ROV Valid x ASPA Invalid -> path-suspect",
		"1 rov   Valid     valid: matches VRP {145.102.136.0/22, AS1199, /22}",
		"origin      AS1199, last AS of AS_PATH",
		"covering    2 VRPs",
		"2 aspa  Invalid   hop_not_authorized: hop AS1199 -> AS65000: AS65000 is not among AS1199's providers",
		"procedure   upstream   from the default: validation.aspa-default-procedure: upstream; no aspa-peers entry for 10.0.0.1 or AS65000",
		"hint        no aspa-peers entry for 10.0.0.1; if it is a provider, set neighbor-role: provider",
		"received    65001 65000 1199",
		"verified    65000 1199   N=2",
		"note        leading AS65001 stripped: router's own AS, FRR BMP encoding",
		"ramps       max_up_ramp 1 < N 2 -> Invalid",
		"data        localhost:3323  serial 7  RTR v2  last serial change 2026-12-02T19:18:37.488109681Z  age 36s  (aspa:AS1199)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
	var failing, deciding string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "<- FAILING") {
			failing = line
		}
		if strings.Contains(line, "DECIDING") {
			deciding = line
		}
	}
	if !strings.Contains(failing, "AS1199") || !strings.Contains(failing, "AS65000") || !strings.Contains(failing, "NotAuthorized") ||
		!strings.Contains(failing, "AS1103") {
		t.Errorf("failing hop line %q", failing)
	}
	if !strings.Contains(deciding, "145.102.136.0/22") || !strings.Contains(deciding, "matched") || !strings.Contains(deciding, "localhost:3323") {
		t.Errorf("deciding VRP line %q", deciding)
	}
}

// --format json passes the API's answer through; no route is an error.
func TestExplainCommand(t *testing.T) {
	body, err := json.Marshal(leakResponse(t))
	if err != nil {
		t.Fatal(err)
	}
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/routes/explain" {
			http.NotFound(w, r)
			return
		}
		gotQuery = r.URL.RawQuery
		if r.URL.Query().Get("prefix") == "198.51.100.0/24" {
			_, _ = w.Write([]byte(`{"schema_version":1,"evaluated_at":"2026-12-02T19:19:13Z","routes":[]}`))
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	out := captureStdout(t, func() {
		cmd := newExplainCmd(&addr)
		cmd.SetArgs([]string{"--prefix", "145.102.136.0/22", "--peer", "10.0.0.1", "--format", "json"})
		if err := cmd.Execute(); err != nil {
			t.Errorf("explain: %v", err)
		}
	})
	if out != string(body) {
		t.Errorf("json output is not the API's answer:\n%s", out)
	}
	if !strings.Contains(gotQuery, "prefix=145.102.136.0%2F22") || !strings.Contains(gotQuery, "peer=10.0.0.1") {
		t.Errorf("query %q", gotQuery)
	}

	captureStdout(t, func() {
		cmd := newExplainCmd(&addr)
		cmd.SetArgs([]string{"--prefix", "198.51.100.0/24"})
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "no route for 198.51.100.0/24") {
			t.Errorf("no route: err %v", err)
		}
	})
	cmd := newExplainCmd(&addr)
	cmd.SetArgs([]string{})
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--prefix is required") {
		t.Errorf("no prefix: err %v", err)
	}
}

// captureStdout returns what f writes to os.Stdout.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() { os.Stdout = old }()
	f()
	w.Close()
	os.Stdout = old
	return <-done
}
