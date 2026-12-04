package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/explain"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/aspa"
)

func explainServer(t *testing.T, withExplainer bool) *Server {
	t.Helper()
	table := routetable.New()
	vs, as := store.NewVRPStore(), store.NewASPAStore()
	vs.AddVRP(types.VRP{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: 65000, MaxLength: 24})
	vs.RebuildIndex()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	engine := validation.NewEngine(vs, as, aspa.NewSelector("upstream", nil), table, log)
	for i, peer := range []string{"10.0.0.1", "10.0.0.9"} {
		path := []uint32{65000, 64496}
		r := &types.Route{Router: netip.MustParseAddr("172.20.20.2"), PeerAddr: netip.MustParseAddr(peer), PeerASN: 65000,
			LocalASN: 65001, Prefix: netip.MustParsePrefix("192.0.2.0/24"), RIBType: types.AdjRIBInPre, PathID: uint32(i),
			ASPath: path, ASPathRaw: []types.ASSegment{{Type: types.ASSegmentSequence, ASNs: path}}}
		engine.ValidateRoute(r)
		table.Insert(r)
	}
	s := NewServer(table, nil, vs, log, "test")
	if withExplainer {
		s.SetExplainer(&explain.Builder{Engine: engine, ASPA: as})
	}
	return s
}

func getExplain(t *testing.T, s *Server, query string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	s.Mux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/routes/explain"+query, nil))
	return rec
}

// One explanation per matching route, the filters of /api/v1/routes
// applied, under the schema version and evaluation time.
func TestExplainEndpoint(t *testing.T) {
	s := explainServer(t, true)
	before := time.Now().UTC()
	rec := getExplain(t, s, "?prefix=192.0.2.0/24")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var r explain.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.SchemaVersion != 1 || len(r.Routes) != 2 || r.EvaluatedAt.Before(before) || r.EvaluatedAt.Location() != time.UTC {
		t.Fatalf("response %+v", r)
	}
	if c := r.Routes[0].Checks[0]; c.Kind != "rov" || c.State != "Invalid" || c.ReasonCode != "invalid_origin" {
		t.Errorf("rov check %+v", c)
	}
	rec = getExplain(t, s, "?prefix=192.0.2.0/24&peer=10.0.0.9")
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil || len(r.Routes) != 1 || r.Routes[0].Route.PeerAddr != "10.0.0.9" {
		t.Errorf("peer filter: %v %+v", err, r.Routes)
	}
	rec = getExplain(t, s, "?prefix=198.51.100.0/24")
	if err := json.Unmarshal(rec.Body.Bytes(), &r); rec.Code != http.StatusOK || err != nil || r.Routes == nil || len(r.Routes) != 0 {
		t.Errorf("no route: %d %v %+v (body %s)", rec.Code, err, r.Routes, rec.Body)
	}
}

func TestExplainEndpointRefuses(t *testing.T) {
	s := explainServer(t, true)
	for q, want := range map[string]int{
		"":                                  http.StatusBadRequest, // prefix required
		"?prefix=192.0.2.0/24&match=longer": http.StatusBadRequest,
		"?prefix=nonsense":                  http.StatusBadRequest,
		"?prefix=192.0.2.0/24&rib=bogus":    http.StatusBadRequest,
	} {
		if rec := getExplain(t, s, q); rec.Code != want {
			t.Errorf("%q: status %d, want %d", q, rec.Code, want)
		}
	}
	if rec := getExplain(t, explainServer(t, false), "?prefix=192.0.2.0/24"); rec.Code != http.StatusNotImplemented {
		t.Errorf("without an explainer: status %d, want 501", rec.Code)
	}
	rec := httptest.NewRecorder()
	s.Mux().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/routes/explain?prefix=192.0.2.0/24", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: status %d", rec.Code)
	}
}
