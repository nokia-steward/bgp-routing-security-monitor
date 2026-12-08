package api

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/explain"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// RouteExplainer explains routes (explain.Builder).
type RouteExplainer interface {
	Explain(route *types.Route, routerName string, now time.Time) explain.Explanation
}

// SetExplainer enables /api/v1/routes/explain. raven serve passes an
// explain.Builder over its engine, ASPA store and RTR cache registry.
func (s *Server) SetExplainer(e RouteExplainer) { s.explainer = e }

// handleExplain answers GET /api/v1/routes/explain: why each route with the
// prefix has its ROV state, ASPA state and posture (see package explain). It
// takes the filter parameters of /api/v1/routes; prefix is required and
// matches exactly, and there are no pages: one prefix has few routes.
func (s *Server) handleExplain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.explainer == nil {
		http.Error(w, "explain needs raven serve's validation engine", http.StatusNotImplemented)
		return
	}
	q := r.URL.Query()
	if q.Get("prefix") == "" {
		http.Error(w, "prefix is required", http.StatusBadRequest)
		return
	}
	if m := q.Get("match"); m != "" && m != "exact" {
		http.Error(w, "explain matches the prefix exactly: match must be exact or absent", http.StatusBadRequest)
		return
	}
	f, err := parseRouteFilter(q, s.filterEnv())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	resp := explain.Response{SchemaVersion: explain.SchemaVersion, EvaluatedAt: now, Routes: []explain.Explanation{}}
	names := map[netip.Addr]string{}
	for _, route := range f.routes(s.table) {
		name, ok := names[route.Router]
		if !ok {
			name = s.routerName(route.Router)
			names[route.Router] = name
		}
		ex := s.explainer.Explain(route, name, now)
		ex.Route.VRF = s.vrfs.Of(route)
		resp.Routes = append(resp.Routes, ex)
	}
	writeJSON(w, resp)
}
