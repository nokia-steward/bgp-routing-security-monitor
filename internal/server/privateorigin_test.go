package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/explain"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Review item 10: a route whose validated origin changed, everything else
// equal, is a change to publish.
func TestSameRouteComparesValidatedOrigin(t *testing.T) {
	a := routerRoute(routerA, "192.0.2.0/24")
	a.ROV = types.ROVResult{State: types.ROVValid, Code: types.ROVReasonValid, Reason: "same", ValidatedOrigin: 64500}
	b := a
	if !sameRoute(&a, &b) {
		t.Fatal("identical routes differ")
	}
	b.ROV.ValidatedOrigin = 64501
	if sameRoute(&a, &b) {
		t.Error("a ValidatedOrigin change is not a change")
	}
}

// /api/v1/routes gives validated_origin for a substituted route and omits
// it otherwise; explain shows the validated origin and where
// private-origin-as and private-origin-mode came from.
func TestPrivateOriginInAPIAndExplain(t *testing.T) {
	cfg := &config.Config{
		Validation: config.ValidationConfig{ROV: true},
		PeerGroups: []config.PeerGroupConfig{
			{Name: "edge", Match: scope.Config{Peers: []string{"80.81.0.0/16"}}, PrivateOriginMode: config.PrivateOriginNearestPublic},
			{Name: "dia", Match: scope.Config{Peers: []string{rsPeer.String() + "/32"}}, PrivateOriginAS: 64500},
		},
	}
	s, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.vrpStore.ReplaceAll([]types.VRP{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: 64500, MaxLength: 24}}, 1, 1)
	sub := routerRoute(routerA, "192.0.2.0/24")
	sub.ASPath = []uint32{64512, 65001}
	plain := routerRoute(routerA, "198.51.100.0/24")
	s.ingestRoute(sub, 1, 1)
	s.ingestRoute(plain, 1, 2)

	rec := httptest.NewRecorder()
	s.apiSrv.Mux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/routes", nil))
	var routes []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &routes); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	for _, r := range routes {
		v, has := r["validated_origin"]
		switch r["prefix"] {
		case "192.0.2.0/24":
			if v != float64(64500) || r["rov"] != "Valid" {
				t.Errorf("substituted route: validated_origin %v, rov %v; want 64500, Valid", v, r["rov"])
			}
		default:
			if has {
				t.Errorf("route %v: validated_origin %v, want omitted", r["prefix"], v)
			}
		}
	}

	rec = httptest.NewRecorder()
	s.apiSrv.Mux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/routes/explain?prefix=192.0.2.0/24", nil))
	var resp explain.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || len(resp.Routes) != 1 {
		t.Fatalf("explain: %v, %s", err, rec.Body.String())
	}
	e := resp.Routes[0]
	if st := e.Settings; st.PrivateOriginAS != (explain.Setting{Value: "64500", From: "peer group dia"}) ||
		st.PrivateOriginMode != (explain.Setting{Value: "nearest-public", From: "peer group edge"}) {
		t.Errorf("settings %+v / %+v", st.PrivateOriginAS, st.PrivateOriginMode)
	}
	rov := e.Checks[0].ROV
	if rov == nil || rov.OriginASN != 65001 || rov.OriginSource != "substituted" || rov.ValidatedOriginASN != 64500 ||
		len(rov.Covering) != 1 || rov.Covering[0].Match != "matched" {
		t.Errorf("rov detail %+v", rov)
	}
}
