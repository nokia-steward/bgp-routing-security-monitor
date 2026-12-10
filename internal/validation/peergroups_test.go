package validation

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/peergroup"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

func boolp(b bool) *bool { return &b }

// groupEngine is rovOffEngine with ROV back on and the given peer groups.
// leakRoute's peer, 10.0.0.1, is in 10.0.0.0/24; otherRoute's is not.
func groupEngine(t *testing.T, groups ...config.PeerGroupConfig) *Engine {
	t.Helper()
	e, _, _ := rovOffEngine(t)
	e.SetROVEnabled(true)
	m, err := peergroup.New(groups, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.SetPeerGroups(m)
	return e
}

func otherRoute() *types.Route {
	r := leakRoute()
	r.PeerAddr = netip.MustParseAddr("10.9.9.9")
	return r
}

var inLeakPeer = scope.Config{Peers: []string{"10.0.0.0/24"}}

func TestPeerGroupROVOff(t *testing.T) {
	e := groupEngine(t, config.PeerGroupConfig{Name: "vpn", Match: inLeakPeer, ROV: boolp(false)})
	r := leakRoute()
	e.ValidateRoute(r)
	if r.ROV.State != types.ROVNotEvaluated || r.ROV.Reason != "ROV disabled for peer group vpn" {
		t.Errorf("ROV = %s %q, want NotEvaluated for peer group vpn", r.ROV.State, r.ROV.Reason)
	}
	if r.ASPA.State != types.ASPAInvalid || r.SecurityPosture != types.PosturePathSuspect {
		t.Errorf("ASPA %s, posture %s: want Invalid and path-suspect (ASPA still runs)", r.ASPA.State, r.SecurityPosture)
	}
	if _, ok := e.ExplainROV(r); ok {
		t.Error("ExplainROV with ROV off for the group: want no trace")
	}
	if tr := e.Trace(r); tr.ROVRun || tr.Profile.Group != "vpn" || tr.ROV.State != types.ROVNotEvaluated {
		t.Errorf("Trace: ROVRun %v, group %q, ROV %s; want false, vpn, NotEvaluated", tr.ROVRun, tr.Profile.Group, tr.ROV.State)
	}

	o := otherRoute()
	e.ValidateRoute(o)
	if o.ROV.State != types.ROVValid {
		t.Errorf("peer outside the group: ROV %s, want Valid", o.ROV.State)
	}
}

func TestPeerGroupASPAOff(t *testing.T) {
	e := groupEngine(t, config.PeerGroupConfig{Name: "vpn", Match: inLeakPeer, ASPA: boolp(false)})
	r := leakRoute()
	e.ValidateRoute(r)
	if r.ASPA.State != types.ASPANotEvaluated || r.ASPA.Reason != "ASPA disabled for peer group vpn" {
		t.Errorf("ASPA = %s %q, want NotEvaluated for peer group vpn", r.ASPA.State, r.ASPA.Reason)
	}
	if r.ROV.State != types.ROVValid || r.SecurityPosture != types.PostureOriginOnly {
		t.Errorf("ROV %s, posture %s: want Valid and origin-only", r.ROV.State, r.SecurityPosture)
	}
	o := otherRoute()
	e.ValidateRoute(o)
	if o.ASPA.State != types.ASPAInvalid {
		t.Errorf("peer outside the group: ASPA %s, want Invalid", o.ASPA.State)
	}
}

// validation.aspa false with a group that turns ASPA on: the group's routes
// are verified, every other peer's get NotEvaluated.
func TestPeerGroupASPAOnWhileOffGlobally(t *testing.T) {
	e := groupEngine(t, config.PeerGroupConfig{Name: "dia", Match: inLeakPeer, ASPA: boolp(true)})
	e.SetASPADefault(false)
	r := leakRoute()
	e.ValidateRoute(r)
	if r.ASPA.State != types.ASPAInvalid {
		t.Errorf("group route: ASPA %s, want Invalid", r.ASPA.State)
	}
	o := otherRoute()
	e.ValidateRoute(o)
	if o.ASPA.State != types.ASPANotEvaluated || o.ASPA.Reason != ASPAReasonDisabled {
		t.Errorf("other route: ASPA %s %q, want NotEvaluated %q", o.ASPA.State, o.ASPA.Reason, ASPAReasonDisabled)
	}

	// No ASPA data yet: the group's routes are Unknown, not Valid.
	e.SetASPAUnavailable(ASPAReasonNoData)
	e.ValidateRoute(r)
	if r.ASPA.State != types.ASPAUnknown || r.ASPA.Reason != ASPAReasonNoData {
		t.Errorf("group route without data: ASPA %s %q, want Unknown %q", r.ASPA.State, r.ASPA.Reason, ASPAReasonNoData)
	}
}

func TestPeerGroupNeighborRole(t *testing.T) {
	e := groupEngine(t, config.PeerGroupConfig{Name: "transit", Match: inLeakPeer, NeighborRole: "provider"})
	r := leakRoute()
	e.ValidateRoute(r)
	if r.ASPA.ProcedureSource != types.ASPASourcePeerGroup || r.ASPA.Procedure != types.ASPADownstream {
		t.Errorf("ASPA source %s, procedure %s: want peer-group, downstream", r.ASPA.ProcedureSource, r.ASPA.Procedure)
	}
	o := otherRoute()
	e.ValidateRoute(o)
	if o.ASPA.ProcedureSource != types.ASPASourceDefault {
		t.Errorf("peer outside the group: source %s, want default", o.ASPA.ProcedureSource)
	}
}

// Revalidation reads the group's switch as ingest does: a VRP change gives
// a route of a ROV-off group no ROV state.
func TestPeerGroupROVOffRevalidation(t *testing.T) {
	e, vrps, table := rovOffEngine(t)
	e.SetROVEnabled(true)
	m, err := peergroup.New([]config.PeerGroupConfig{{Name: "vpn", Match: inLeakPeer, ROV: boolp(false)}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.SetPeerGroups(m)
	r := leakRoute()
	r.ASPath = []uint32{65000, 64511} // no ASPA: only ROV could change
	e.ValidateRoute(r)
	table.Insert(r)

	vrps.AddVRP(types.VRP{Prefix: r.Prefix, ASN: 1, MaxLength: 24})
	vrps.RebuildIndex()
	if rv := revalidateAll(e); rv.Changed != 0 {
		t.Errorf("pass changed %d routes, want 0", rv.Changed)
	}
	if got := table.Get(r.Key()); got == nil || got.ROV.State != types.ROVNotEvaluated {
		t.Errorf("after revalidation: %+v, want ROV NotEvaluated", got)
	}
}

// A Loc-RIB route matches its group by the neighbor AS from its path.
func TestPeerGroupLocRIB(t *testing.T) {
	e := groupEngine(t, config.PeerGroupConfig{Name: "transit", Match: scope.Config{ASNs: []string{"65000"}}, NeighborRole: "provider"})
	r := leakRoute()
	r.RIBType = types.LocRIB
	r.PeerAddr = netip.Addr{}
	e.ValidateRoute(r)
	if r.ASPA.ProcedureSource != types.ASPASourcePeerGroup {
		t.Errorf("Loc-RIB via AS65000: source %s, want peer-group", r.ASPA.ProcedureSource)
	}
	if p := e.Profile(r); p.Group != "transit" {
		t.Errorf("Profile = %+v, want transit", p)
	}
}

// Origin substitution agrees across ingest, the API's VRP trace, explain's
// trace, snapshot restore and revalidation: each re-derives ROV, and each
// must apply the peer group's private-origin-as.
func TestPeerGroupSubstitutionAgrees(t *testing.T) {
	e, _, table := rovOffEngine(t) // VRP 192.0.2.0/24 AS1199
	e.SetROVEnabled(true)
	m, err := peergroup.New([]config.PeerGroupConfig{{Name: "dia", Match: inLeakPeer, PrivateOriginAS: 1199}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.SetPeerGroups(m)
	newRoute := func() *types.Route {
		r := leakRoute()
		r.ASPath = []uint32{65000, 64512}
		return r
	}
	const note = "origin AS64512 is private; validated as AS1199 per peer group dia"

	// Ingest.
	r := newRoute()
	e.ValidateRoute(r)
	if r.ROV.State != types.ROVValid || r.ROV.ValidatedOrigin != 1199 || !strings.HasSuffix(r.ROV.Reason, note) {
		t.Fatalf("ingest: %+v, want Valid as AS1199", r.ROV)
	}
	// The API's VRP trace.
	if ex, ok := e.ExplainROV(r); !ok || len(ex.Matched) != 1 {
		t.Errorf("ExplainROV: %+v %v, want the VRP matched", ex, ok)
	}
	// Explain's trace.
	if tr := e.Trace(r); tr.ROV.State != types.ROVValid || tr.ROV.ValidatedOrigin != 1199 || len(tr.ROVExplanation.Matched) != 1 {
		t.Errorf("Trace: %+v, want Valid as AS1199 with the VRP matched", tr.ROV)
	}
	// Snapshot restore: only the state survives; the reason is re-derived.
	restored := newRoute()
	restored.ROV = types.ROVResult{State: types.ROVValid}
	if !e.RestoreROVReason(restored) || restored.ROV.ValidatedOrigin != 1199 || !strings.HasSuffix(restored.ROV.Reason, note) {
		t.Errorf("restore: %+v, want the substituted Valid", restored.ROV)
	}
	// Revalidation: nothing changed, so the route is left as it is.
	table.Insert(r)
	if rv := revalidateAll(e); rv.Changed != 0 {
		t.Errorf("revalidation changed %d routes, want 0", rv.Changed)
	}
	if got := table.Get(r.Key()); got == nil || got.ROV.State != types.ROVValid || got.ROV.ValidatedOrigin != 1199 {
		t.Errorf("after revalidation: %+v", got)
	}

	// A peer outside the group is validated as its raw origin.
	o := newRoute()
	o.PeerAddr = netip.MustParseAddr("10.9.9.9")
	e.ValidateRoute(o)
	if o.ROV.State != types.ROVInvalid || o.ROV.ValidatedOrigin != 0 {
		t.Errorf("outside the group: %+v, want Invalid, no substitution", o.ROV)
	}
}
