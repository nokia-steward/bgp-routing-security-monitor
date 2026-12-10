package validation

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/aspa"
)

// rovOffEngine is an engine with ROV switched off (validation.rov false),
// ASPA data loaded, and a VRP that would make leakRoute ROV Valid.
func rovOffEngine(t *testing.T) (*Engine, *store.VRPStore, *routetable.Table) {
	t.Helper()
	vrps := store.NewVRPStore()
	vrps.AddVRP(types.VRP{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: 1199, MaxLength: 24})
	vrps.RebuildIndex()
	aspas := store.NewASPAStore()
	aspas.AddProvider(1199, 1103) // [65000 1199] from upstream AS65000 is a leak
	table := routetable.New()
	e := NewEngine(vrps, aspas, aspa.NewSelector("upstream", nil), table, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.SetROVEnabled(false)
	return e, vrps, table
}

func leakRoute() *types.Route {
	return &types.Route{
		PeerAddr: netip.MustParseAddr("10.0.0.1"),
		PeerASN:  65000,
		Prefix:   netip.MustParsePrefix("192.0.2.0/24"),
		ASPath:   []uint32{65000, 1199},
		RIBType:  types.AdjRIBInPre,
	}
}

// validation.rov false is ROV NotEvaluated, and ASPA still runs: it used to
// skip ASPA too, so a route leak went unseen with ROV off. The leak's
// posture is path-suspect.
func TestROVOffStillRunsASPA(t *testing.T) {
	e, _, _ := rovOffEngine(t)
	r := leakRoute()
	e.ValidateRoute(r)
	if r.ROV.State != types.ROVNotEvaluated || r.ROV.Reason != ROVReasonDisabled || len(r.ROV.MatchedVRPs) != 0 {
		t.Errorf("ROV = %s %q %v, want NotEvaluated %q and no VRPs", r.ROV.State, r.ROV.Reason, r.ROV.MatchedVRPs, ROVReasonDisabled)
	}
	if r.ASPA.State != types.ASPAInvalid {
		t.Errorf("ASPA = %s, want Invalid (ASPA runs with ROV off)", r.ASPA.State)
	}
	if r.SecurityPosture != types.PosturePathSuspect {
		t.Errorf("posture = %s, want path-suspect", r.SecurityPosture)
	}

	e.SetROVEnabled(true)
	e.ValidateRoute(r)
	if r.ROV.State != types.ROVValid {
		t.Errorf("with ROV on again, ROV = %s, want Valid", r.ROV.State)
	}
}

// Revalidation reads the same switch as ingest: with ROV off, a VRP change
// does not give a route an ROV state. Revalidated used to run ROV whatever
// validation.rov said.
func TestROVOffRevalidationAssignsNoROVState(t *testing.T) {
	e, vrps, table := rovOffEngine(t)
	r := leakRoute()
	r.ASPath = []uint32{65000, 64511} // no ASPA: Unknown, so only ROV could change
	e.ValidateRoute(r)
	table.Insert(r)

	vrps.AddVRP(types.VRP{Prefix: r.Prefix, ASN: 1, MaxLength: 24}) // would make it Invalid
	vrps.RebuildIndex()
	rv := revalidateAll(e)
	if rv.Changed != 0 {
		t.Errorf("pass changed %d routes, want 0", rv.Changed)
	}
	got := table.Get(r.Key())
	if got.ROV.State != types.ROVNotEvaluated || got.SecurityPosture != types.PostureNotEvaluated {
		t.Errorf("after revalidation ROV = %s posture %s, want NotEvaluated not-evaluated", got.ROV.State, got.SecurityPosture)
	}
	if _, changed := e.Revalidated(got); changed {
		t.Error("Revalidated reports a change with ROV off")
	}
}

// The API's VRP trace and snapshot restore read the switch too: no trace
// for a route ROV was not run on, and a restored route gets no ROV reason
// computed from the VRPs.
func TestROVOffExplainAndRestore(t *testing.T) {
	e, _, _ := rovOffEngine(t)
	r := leakRoute()
	if ex, ok := e.ExplainROV(r); ok || len(ex.Matched) != 0 {
		t.Errorf("ExplainROV with ROV off = %+v, %v; want nothing, false", ex, ok)
	}

	restored := leakRoute()
	restored.ROV.State = types.ROVNotEvaluated
	if !e.RestoreROVReason(restored) || restored.ROV.Reason != ROVReasonDisabled || restored.ROV.Code != types.ROVReasonUnknown {
		t.Errorf("restore of a NotEvaluated route = %+v, want NotEvaluated with reason %q", restored.ROV, ROVReasonDisabled)
	}
	stale := leakRoute()
	stale.ROV.State = types.ROVValid // written while ROV was on
	if e.RestoreROVReason(stale) || stale.ROV.State != types.ROVValid || stale.ROV.Code != types.ROVReasonUnknown {
		t.Errorf("restore of a Valid route with ROV off changed it: %+v", stale.ROV)
	}

	e.SetROVEnabled(true)
	if ex, ok := e.ExplainROV(r); !ok || len(ex.Matched) != 1 {
		t.Errorf("ExplainROV with ROV on = %d matched, %v; want 1, true", len(ex.Matched), ok)
	}
}

// validation.aspa false is ASPA NotEvaluated, not Unknown; posture treats
// it as Unknown. It is not counted in raven_aspa_validations_total.
func TestASPAOffIsNotEvaluated(t *testing.T) {
	e, _, _ := rovOffEngine(t)
	e.SetROVEnabled(true)
	e.SetASPAUnavailable(ASPAReasonDisabled)
	r := leakRoute()
	e.ValidateRoute(r)
	if r.ASPA.State != types.ASPANotEvaluated || r.ASPA.Reason != ASPAReasonDisabled {
		t.Errorf("ASPA = %s %q, want NotEvaluated %q", r.ASPA.State, r.ASPA.Reason, ASPAReasonDisabled)
	}
	if r.SecurityPosture != types.PostureOriginOnly {
		t.Errorf("posture = %s, want origin-only (ROV Valid, ASPA as Unknown)", r.SecurityPosture)
	}

	e.SetASPAUnavailable(ASPAReasonNoData)
	e.ValidateRoute(r)
	if r.ASPA.State != types.ASPAUnknown {
		t.Errorf("with no ASPA data, ASPA = %s, want Unknown", r.ASPA.State)
	}
}
