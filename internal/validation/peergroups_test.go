package validation

import (
	"net/netip"
	"slices"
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

// cleanRoute is leakRoute without the leak: AS1199 has no ASPA, so ASPA is
// Unknown.
func cleanRoute() *types.Route {
	r := leakRoute()
	r.ASPath = []uint32{65000, 64511}
	return r
}

var inLeakPeer = scope.Config{Peers: []string{"10.0.0.0/24"}}

// rov: false in a peer group: ROV NotEvaluated for its peers' routes, so
// not-evaluated without a leak and path-suspect with one (ASPA still runs);
// other peers keep validation.rov.
func TestPeerGroupROVOff(t *testing.T) {
	e := groupEngine(t, config.PeerGroupConfig{Name: "vpn", Match: inLeakPeer, ROV: boolp(false)})
	c := cleanRoute()
	e.ValidateRoute(c)
	if c.ROV.State != types.ROVNotEvaluated || c.ROV.Reason != ROVReasonDisabled || c.SecurityPosture != types.PostureNotEvaluated {
		t.Errorf("no leak: ROV %s %q, posture %s; want NotEvaluated, not-evaluated", c.ROV.State, c.ROV.Reason, c.SecurityPosture)
	}
	r := leakRoute()
	e.ValidateRoute(r)
	if r.ASPA.State != types.ASPAInvalid || r.SecurityPosture != types.PosturePathSuspect {
		t.Errorf("leak: ASPA %s, posture %s; want Invalid and path-suspect", r.ASPA.State, r.SecurityPosture)
	}
	if _, ok := e.ExplainROV(r); ok {
		t.Error("ExplainROV with ROV off for the group: want no trace")
	}
	tr := e.Trace(r)
	if tr.ROVRun || tr.ROVOn || !tr.ASPAOn || tr.Profile.ROV.Group != "vpn" || !slices.Equal(tr.Profile.Groups, []string{"vpn"}) {
		t.Errorf("Trace: ROVRun %v ROVOn %v ASPAOn %v profile %+v", tr.ROVRun, tr.ROVOn, tr.ASPAOn, tr.Profile)
	}

	o := otherRoute()
	e.ValidateRoute(o)
	if o.ROV.State != types.ROVValid {
		t.Errorf("peer outside the group: ROV %s, want Valid", o.ROV.State)
	}
	if p := e.Profile(o); p.Groups != nil {
		t.Errorf("peer outside the group: profile %+v", p)
	}
}

// rov: true in a group turns ROV on for its peers with validation.rov off.
func TestPeerGroupROVOnWhileOffGlobally(t *testing.T) {
	e := groupEngine(t, config.PeerGroupConfig{Name: "dia", Match: inLeakPeer, ROV: boolp(true)})
	e.SetROVEnabled(false)
	r := leakRoute()
	e.ValidateRoute(r)
	if r.ROV.State != types.ROVValid {
		t.Errorf("group route: ROV %s, want Valid", r.ROV.State)
	}
	o := otherRoute()
	e.ValidateRoute(o)
	if o.ROV.State != types.ROVNotEvaluated {
		t.Errorf("other route: ROV %s, want NotEvaluated", o.ROV.State)
	}
}

func TestPeerGroupASPAOff(t *testing.T) {
	e := groupEngine(t, config.PeerGroupConfig{Name: "vpn", Match: inLeakPeer, ASPA: boolp(false)})
	r := leakRoute()
	e.ValidateRoute(r)
	if r.ASPA.State != types.ASPANotEvaluated || r.ASPA.Reason != ASPAReasonDisabled {
		t.Errorf("ASPA = %s %q, want NotEvaluated %q", r.ASPA.State, r.ASPA.Reason, ASPAReasonDisabled)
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
// are verified, every other peer's get NotEvaluated; ASPAUsed says ASPA
// data must be tracked. Without data the group's routes are Unknown, and
// the switched-off ones stay NotEvaluated: data and switch never stand in
// for one another.
func TestPeerGroupASPAOnWhileOffGlobally(t *testing.T) {
	e := groupEngine(t, config.PeerGroupConfig{Name: "dia", Match: inLeakPeer, ASPA: boolp(true)})
	e.SetASPAEnabled(false)
	if !e.ASPAUsed() {
		t.Fatal("ASPAUsed false with a group turning ASPA on")
	}
	r, o := leakRoute(), otherRoute()
	e.ValidateRoute(r)
	e.ValidateRoute(o)
	if r.ASPA.State != types.ASPAInvalid {
		t.Errorf("group route: ASPA %s, want Invalid", r.ASPA.State)
	}
	if o.ASPA.State != types.ASPANotEvaluated || o.ASPA.Reason != ASPAReasonDisabled {
		t.Errorf("other route: ASPA %s %q, want NotEvaluated %q", o.ASPA.State, o.ASPA.Reason, ASPAReasonDisabled)
	}

	if !e.SetASPAData(false) {
		t.Error("SetASPAData(false) on a new engine reports no change")
	}
	e.ValidateRoute(r)
	e.ValidateRoute(o)
	if r.ASPA.State != types.ASPAUnknown || r.ASPA.Reason != ASPAReasonNoData {
		t.Errorf("group route without data: ASPA %s %q, want Unknown %q", r.ASPA.State, r.ASPA.Reason, ASPAReasonNoData)
	}
	if o.ASPA.State != types.ASPANotEvaluated || o.ASPA.Reason != ASPAReasonDisabled {
		t.Errorf("other route without data: ASPA %s %q, want NotEvaluated %q", o.ASPA.State, o.ASPA.Reason, ASPAReasonDisabled)
	}

	// No group turning ASPA on and validation.aspa off: ASPA used nowhere.
	off := groupEngine(t, config.PeerGroupConfig{Name: "vpn", Match: inLeakPeer, ASPA: boolp(false)})
	off.SetASPAEnabled(false)
	if off.ASPAUsed() {
		t.Error("ASPAUsed true with ASPA off everywhere")
	}
}

func TestPeerGroupNeighborRole(t *testing.T) {
	e := groupEngine(t, config.PeerGroupConfig{Name: "transit", Match: inLeakPeer, NeighborRole: "provider"})
	r := leakRoute()
	e.ValidateRoute(r)
	if r.ASPA.ProcedureSource != types.ASPASourcePeerGroup || r.ASPA.Procedure != types.ASPADownstream {
		t.Errorf("ASPA source %s, procedure %s: want peer-group, downstream", r.ASPA.ProcedureSource, r.ASPA.Procedure)
	}
	if tr := e.Trace(r); tr.Selection.Group != "transit" || tr.Selection.Role != "provider" {
		t.Errorf("Trace selection %+v, want group transit, provider", tr.Selection)
	}
	o := otherRoute()
	e.ValidateRoute(o)
	if o.ASPA.ProcedureSource != types.ASPASourceDefault {
		t.Errorf("peer outside the group: source %s, want default", o.ASPA.ProcedureSource)
	}
}

// Antoine's mobile example: one group turns ROV off for a VRF, a later one
// sets the neighbor-role of some of its peers. A peer in both gets each
// setting from the group that sets it.
func TestPeerGroupSettingsFromTwoGroups(t *testing.T) {
	e := groupEngine(t,
		config.PeerGroupConfig{Name: "mobile-no-rov", Match: scope.Config{Peers: []string{"10.0.0.0/8"}}, ROV: boolp(false)},
		config.PeerGroupConfig{Name: "mobile-customers", Match: inLeakPeer, NeighborRole: "customer"},
	)
	r := cleanRoute()
	e.ValidateRoute(r)
	if r.ROV.State != types.ROVNotEvaluated || r.ASPA.ProcedureSource != types.ASPASourcePeerGroup || r.ASPA.Procedure != types.ASPAUpstream {
		t.Errorf("ROV %s, ASPA source %s procedure %s; want NotEvaluated, peer-group, upstream",
			r.ROV.State, r.ASPA.ProcedureSource, r.ASPA.Procedure)
	}
	tr := e.Trace(r)
	if !slices.Equal(tr.Profile.Groups, []string{"mobile-no-rov", "mobile-customers"}) ||
		tr.Profile.ROV.Group != "mobile-no-rov" || tr.Selection.Group != "mobile-customers" {
		t.Errorf("Trace profile %+v, selection %+v", tr.Profile, tr.Selection)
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
	r := cleanRoute() // no ASPA: only ROV could change
	e.ValidateRoute(r)
	table.Insert(r)

	vrps.AddVRP(types.VRP{Prefix: r.Prefix, ASN: 1, MaxLength: 24})
	vrps.RebuildIndex()
	if rv := revalidateAll(e); rv.Changed != 0 {
		t.Errorf("pass changed %d routes, want 0", rv.Changed)
	}
	if got := table.Get(r.Key()); got == nil || got.ROV.State != types.ROVNotEvaluated || got.SecurityPosture != types.PostureNotEvaluated {
		t.Errorf("after revalidation: %+v, want ROV NotEvaluated, not-evaluated", got)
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
	if p := e.Profile(r); !slices.Equal(p.Groups, []string{"transit"}) || p.NeighborRole.Group != "transit" {
		t.Errorf("Profile = %+v, want transit", p)
	}
}
