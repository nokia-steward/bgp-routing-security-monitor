package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/api"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// A route not validated yet counts as pending in raven_routes_total, the
// status posture counts and the routes API, not as unverified; a route with
// ROV off counts as not-evaluated. Both are in raven_route_table_size.
func TestPendingAndNotEvaluatedCounts(t *testing.T) {
	s := newTestServer(t)

	unvalidated := routerRoute(routerA, "192.0.2.0/24")
	s.table.Insert(&unvalidated) // never through ValidateRoute: posture ""

	s.engine.SetROVEnabled(false)
	s.ingestRoute(routerRoute(routerA, "198.51.100.0/24"), 1, 1) // ROV off, no ASPA: not-evaluated

	s.updateRouteMetrics()
	labels := func(posture string) map[string]string {
		return map[string]string{"posture": posture, "afi": "ipv4", "rib": "adj-rib-in-pre", "vrf": "global"}
	}
	for posture, want := range map[string]float64{"pending": 1, "not-evaluated": 1, "unverified": 0} {
		if got := gaugeValue(t, "raven_routes_total", labels(posture)); got != want {
			t.Errorf("raven_routes_total{posture=%q} = %v, want %v", posture, got, want)
		}
	}
	if got := gaugeValue(t, "raven_route_table_size", map[string]string{"rib": "adj-rib-in-pre", "vrf": "global"}); got != 2 {
		t.Errorf("raven_route_table_size = %v, want 2", got)
	}

	rec := httptest.NewRecorder()
	s.apiSrv.Mux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	var st api.StatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if bp := st.RouteTable.ByPosture; bp["pending"] != 1 || bp["not-evaluated"] != 1 || bp["unverified"] != 0 {
		t.Errorf("status by_posture %v, want pending 1, not-evaluated 1", bp)
	}

	rec = httptest.NewRecorder()
	s.apiSrv.Mux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/routes?posture=pending", nil))
	var routes []api.RouteResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &routes); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	if len(routes) != 1 || routes[0].Prefix != "192.0.2.0/24" || routes[0].Posture != string(types.PosturePending) {
		t.Errorf("routes?posture=pending = %+v, want the unvalidated route, posture pending", routes)
	}
}
