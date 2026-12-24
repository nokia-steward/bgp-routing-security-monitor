package server

import (
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/bmp"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// The OpenTelemetry per-peer route counts carry each route's real posture
// (pending for one not validated yet), not "unverified" for all; a peer
// with no Adj-RIB-In pre-policy routes still reports every posture at 0,
// and the counts add up to the peer's routes.
func TestPeerRouteCountsByPosture(t *testing.T) {
	s := newTestServer(t)
	s.vrpStore.ReplaceAll([]types.VRP{{Prefix: netip.MustParsePrefix("1.1.1.0/24"), ASN: 13335, MaxLength: 24}}, 1, 1)

	s.ingestRoute(routerRoute(routerA, "1.1.1.0/24"), 1, 1) // ROV Valid
	s.ingestRoute(routerRoute(routerA, "9.9.9.0/24"), 1, 2) // ROV NotFound
	unvalidated := routerRoute(routerA, "192.0.2.0/24")
	s.table.Insert(&unvalidated) // never validated: pending
	locRIB := routerRoute(routerA, "1.1.1.0/24")
	locRIB.RIBType = types.LocRIB
	s.ingestRoute(locRIB, 1, 3)

	rs := bmp.Peer{Router: routerA, Addr: rsPeer, ASN: 6695}
	idle := bmp.Peer{Router: routerA, Addr: netip.MustParseAddr("198.51.100.9"), ASN: 64500}
	got := map[[3]string]int64{}
	for _, c := range s.peerRouteCounts([]bmp.Peer{rs, idle}) {
		if c.Posture == "" || !types.IsPosture(types.SecurityPosture(c.Posture)) {
			t.Errorf("%+v: posture is not a posture", c)
		}
		k := [3]string{c.PeerAddr, c.RIB, c.Posture}
		if _, dup := got[k]; dup {
			t.Errorf("%v reported twice", k)
		}
		got[k] = c.Count
	}

	want := map[[3]string]int64{
		{rsPeer.String(), "adj-rib-in-pre", "origin-only"}: 1,
		{rsPeer.String(), "adj-rib-in-pre", "unverified"}:  1,
		{rsPeer.String(), "adj-rib-in-pre", "pending"}:     1,
		{rsPeer.String(), "loc-rib", "origin-only"}:        1,
	}
	var rsTotal int64
	for k, n := range got {
		if k[0] == rsPeer.String() {
			rsTotal += n
		}
		if n != want[k] {
			t.Errorf("%v = %d, want %d", k, n, want[k])
		}
	}
	if rsTotal != 4 {
		t.Errorf("route server's counts add up to %d, want its 4 routes", rsTotal)
	}
	for _, p := range types.PostureStrings() {
		for _, peer := range []string{rsPeer.String(), "198.51.100.9"} {
			if _, ok := got[[3]string{peer, "adj-rib-in-pre", p}]; !ok {
				t.Errorf("%s: no adj-rib-in-pre series for posture %s", peer, p)
			}
		}
	}
	if _, ok := got[[3]string{rsPeer.String(), "loc-rib", "secured"}]; !ok {
		t.Error("a RIB with routes does not report every posture")
	}
	if _, ok := got[[3]string{rsPeer.String(), "adj-rib-out-post", "secured"}]; ok {
		t.Error("a RIB with no routes reports a posture")
	}
}
