package api

import (
	"fmt"
	"net/http"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/audit"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/vrf"
)

// AuditHandler serves the router security posture audit endpoint.
type AuditHandler struct {
	table *routetable.Table
	vrfs  *vrf.Resolver
}

// NewAuditHandler creates a new AuditHandler backed by the given route
// table; vrfs names VRFs (nil when none are configured).
func NewAuditHandler(table *routetable.Table, vrfs *vrf.Resolver) *AuditHandler {
	return &AuditHandler{table: table, vrfs: vrfs}
}

// RegisterRoutes registers the audit endpoint on the given mux.
func (h *AuditHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/audit", h.handleAudit)
}

func (h *AuditHandler) handleAudit(w http.ResponseWriter, r *http.Request) {
	routerID := r.URL.Query().Get("router")
	if routerID == "" {
		httpError(w, fmt.Errorf("router query parameter required"), http.StatusBadRequest)
		return
	}
	// One RIB: Adj-RIB-In pre-policy unless the rib parameter names
	// another (types.ParseRIBType, so pre-policy and post-policy work too).
	rib := types.AdjRIBInPre
	if v := r.URL.Query().Get("rib"); v != "" {
		var err error
		if rib, err = types.ParseRIBType(v); err != nil {
			httpError(w, err, http.StatusBadRequest)
			return
		}
	}
	// vrf and rd limit the audit to those instances: totals, coverage,
	// offenders and peer rows alike. router and peer are not scope here:
	// router is what the audit is of.
	q := r.URL.Query()
	sc, err := scope.Parse(scope.Config{VRFs: listParam(q, "vrf"), RDs: listParam(q, "rd")})
	if err == nil {
		err = checkVRFs(sc, h.vrfs)
	}
	if err != nil {
		httpError(w, err, http.StatusBadRequest)
		return
	}
	routes := h.table.AllOfRIB(rib)
	if !sc.IsZero() {
		env := filterEnv{vrfs: h.vrfs}
		kept := routes[:0]
		for _, rt := range routes {
			if sc.Matches(env.subject(rt, false, sc.NeedsVRF())) {
				kept = append(kept, rt)
			}
		}
		routes = kept
	}
	report := audit.Analyze(routerID, rib, routes, h.vrfs.OfPeer)
	writeJSON(w, report)
}
