package validation

import (
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/aspa"
)

// Adj-RIB-In fixture for the leading local AS (FRR 10.2.5). The router is
// AS65000 (locL). It learned [N O] from its eBGP neighbor N = AS64510; O =
// AS64500 lists N as its provider, and N lists only AS64999. Verified
// upstream, [N O] is Valid (O→N authorized). FRR reports it as [L N O]: the
// extra hop N→L is not authorized (N's ASPA lacks L), so verifying the path
// as reported makes it Invalid. The state shows which path was verified.
func leadingASEngine(t *testing.T, peers []config.ASPAPeer) *Engine {
	t.Helper()
	aspas := store.NewASPAStore()
	aspas.AddProvider(locO, locN)
	aspas.AddProvider(locN, 64999)
	sel := aspa.NewSelector("upstream", peers)
	return NewEngine(store.NewVRPStore(), aspas, sel, routetable.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

var leadingASRouter = netip.MustParseAddr("192.0.2.77")

func adjRIBInRoute(rib types.RIBType, peerASN uint32, path ...uint32) *types.Route {
	return &types.Route{
		Router: leadingASRouter, PeerType: types.PeerTypeGlobal, PeerAddr: netip.MustParseAddr("10.0.1.2"),
		PeerASN: peerASN, LocalASN: locL, Prefix: netip.MustParsePrefix("203.0.113.0/24"),
		ASPath: path, ASPathRaw: []types.ASSegment{{Type: types.ASSegmentSequence, ASNs: path}}, RIBType: rib,
	}
}

func hopsInto(hops []types.ASPAHop, provider uint32) bool {
	for _, h := range hops {
		if h.ProviderASN == provider {
			return true
		}
	}
	return false
}

// FRR-style: on Adj-RIB-In pre- and post-policy from an eBGP peer, the
// router's own AS in front is not verified, the route says so, and it keeps
// its path as received.
func TestAdjRIBInLeadingLocalASStripped(t *testing.T) {
	e := leadingASEngine(t, nil)
	for _, rib := range []types.RIBType{types.AdjRIBInPre, types.AdjRIBInPost} {
		path := []uint32{locL, locN, locO}
		r := adjRIBInRoute(rib, locN, path...)
		e.ValidateRoute(r)
		if r.ASPA.State != types.ASPAValid || !r.ASPA.LeadingLocalASStripped {
			t.Errorf("%s: ASPA %s, stripped %v; want Valid, stripped", rib, r.ASPA.State, r.ASPA.LeadingLocalASStripped)
		}
		if hopsInto(r.ASPA.HopDetails, locL) {
			t.Errorf("%s: a hop into the router's own AS was verified: %+v", rib, r.ASPA.HopDetails)
		}
		if !slices.Equal(r.ASPath, path) || len(r.ASPathRaw) != 1 || !slices.Equal(r.ASPathRaw[0].ASNs, path) {
			t.Errorf("%s: stored path %v / %v, want it as received, %v", rib, r.ASPath, r.ASPathRaw, path)
		}
	}
}

// Only the first AS is removed on Adj-RIB-In: a second copy stays a hop.
func TestAdjRIBInLeadingLocalASOnlyFirst(t *testing.T) {
	e := leadingASEngine(t, nil)
	r := adjRIBInRoute(types.AdjRIBInPre, locN, locL, locL, locN, locO)
	e.ValidateRoute(r)
	if r.ASPA.State != types.ASPAInvalid || !r.ASPA.LeadingLocalASStripped || !hopsInto(r.ASPA.HopDetails, locL) {
		t.Errorf("ASPA %s, stripped %v, hops %+v; want Invalid on the hop N→L that remains, stripped",
			r.ASPA.State, r.ASPA.LeadingLocalASStripped, r.ASPA.HopDetails)
	}
}

// Nothing is removed from a path that is not led by the router's own AS,
// from an iBGP peer's, from one whose local AS is not known, or from an
// Adj-RIB-Out route.
func TestAdjRIBInLeadingLocalASUntouched(t *testing.T) {
	e := leadingASEngine(t, nil)
	for _, tc := range []struct {
		name  string
		route *types.Route
		state types.ASPAState
	}{
		{"first AS is the neighbor's", adjRIBInRoute(types.AdjRIBInPre, locN, locN, locO), types.ASPAValid},
		{"first AS is another AS", adjRIBInRoute(types.AdjRIBInPre, locN, 64998, locN, locO), types.ASPAInvalid},
		{"iBGP peer", adjRIBInRoute(types.AdjRIBInPre, locL, locL, locN, locO), types.ASPAInvalid},
		{"local AS not known", func() *types.Route {
			r := adjRIBInRoute(types.AdjRIBInPre, locN, locL, locN, locO)
			r.LocalASN = 0
			return r
		}(), types.ASPAInvalid},
		{"Adj-RIB-Out", adjRIBInRoute(types.AdjRIBOutPre, locN, locL, locN, locO), types.ASPAUnverifiable},
	} {
		e.ValidateRoute(tc.route)
		if tc.route.ASPA.State != tc.state || tc.route.ASPA.LeadingLocalASStripped {
			t.Errorf("%s: ASPA %s, stripped %v; want %s, not stripped",
				tc.name, tc.route.ASPA.State, tc.route.ASPA.LeadingLocalASStripped, tc.state)
		}
	}
}

// Loc-RIB keeps its own rule, every leading copy removed (see also
// TestLocRIBASPAProcedureFromNeighborAS), and now records it too.
func TestLocRIBLeadingLocalASUnchanged(t *testing.T) {
	e := leadingASEngine(t, nil)
	for _, tc := range []struct {
		path     []uint32
		stripped bool
	}{
		{[]uint32{locL, locL, locN, locO}, true},
		{[]uint32{locL, locN, locO}, true},
		{[]uint32{locN, locO}, false},
	} {
		r := locRIBTestRoute(tc.path...)
		e.ValidateRoute(r)
		if r.ASPA.State != types.ASPAValid || r.ASPA.LeadingLocalASStripped != tc.stripped {
			t.Errorf("Loc-RIB %v: ASPA %s, stripped %v; want Valid, stripped %v",
				tc.path, r.ASPA.State, r.ASPA.LeadingLocalASStripped, tc.stripped)
		}
	}
}

// The neighbor-AS check runs on the path without the router's AS: an FRR
// path from a customer whose role is configured passes it.
func TestNeighborCheckPassesOnStrippedPath(t *testing.T) {
	e := leadingASEngine(t, []config.ASPAPeer{{Address: "10.0.1.2", NeighborRole: "customer"}})
	r := adjRIBInRoute(types.AdjRIBInPre, locN, locL, locN, locO)
	e.ValidateRoute(r)
	if r.ASPA.State != types.ASPAValid || r.ASPA.Reason != "" || r.ASPA.ProcedureSource != types.ASPASourceConfigAddress {
		t.Errorf("ASPA %s/%s (%q), want Valid/config-address and no reason", r.ASPA.State, r.ASPA.ProcedureSource, r.ASPA.Reason)
	}
}

// With ASPA not run the flag still describes the path.
func TestLeadingLocalASFlagWithASPAOff(t *testing.T) {
	e := leadingASEngine(t, nil)
	e.SetASPAUnavailable(ASPAReasonDisabled)
	r := adjRIBInRoute(types.AdjRIBInPre, locN, locL, locN, locO)
	e.ValidateRoute(r)
	if r.ASPA.State != types.ASPANotEvaluated || !r.ASPA.LeadingLocalASStripped {
		t.Errorf("ASPA %s, stripped %v; want NotEvaluated, stripped", r.ASPA.State, r.ASPA.LeadingLocalASStripped)
	}
}

func strippedCount(t *testing.T, router string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "raven_bmp_leading_local_as_stripped_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "router" && l.GetValue() == router {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// Each announcement whose path lost the router's AS is counted once, under
// the router's sysName (its address without one); revalidation, which
// re-derives the flag, does not count; an untouched path does not count.
func TestLeadingLocalASCounter(t *testing.T) {
	e := leadingASEngine(t, nil)
	byAddr := leadingASRouter.String()
	before := strippedCount(t, byAddr)
	r := adjRIBInRoute(types.AdjRIBInPre, locN, locL, locN, locO)
	e.ValidateRoute(r)
	if got := strippedCount(t, byAddr) - before; got != 1 {
		t.Fatalf("counted %v under %s, want 1", got, byAddr)
	}
	if _, changed := e.Revalidated(r); changed {
		t.Errorf("revalidation against the same stores changed the route")
	}
	e.SetASPAUnavailable(ASPAReasonNoData) // revalidation now has a change to make
	cp, changed := e.Revalidated(r)
	if !changed || !cp.ASPA.LeadingLocalASStripped {
		t.Errorf("revalidated: changed %v, stripped %v; want a change keeping the flag", changed, cp.ASPA.LeadingLocalASStripped)
	}
	e.SetASPAUnavailable("")
	e.ValidateRoute(adjRIBInRoute(types.AdjRIBInPre, locN, locN, locO))
	if got := strippedCount(t, byAddr) - before; got != 1 {
		t.Errorf("after revalidation and an untouched path: counted %v, want still 1", got)
	}

	e.SetRouterNamer(func(netip.Addr) string { return "edge1" })
	named := strippedCount(t, "edge1")
	e.ValidateRoute(adjRIBInRoute(types.AdjRIBInPost, locN, locL, locN, locO))
	if got := strippedCount(t, "edge1") - named; got != 1 {
		t.Errorf("counted %v under the sysName, want 1", got)
	}
}
