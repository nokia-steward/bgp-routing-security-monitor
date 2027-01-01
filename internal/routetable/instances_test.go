package routetable

import (
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// instRoute is route i of peer on router, in instance rd and RIB rib,
// owned by session.
func instRoute(router, peer netip.Addr, rd uint64, rib types.RIBType, i int, session uint64) *types.Route {
	r := ownedRoute(peer, i, session)
	r.Router, r.PeerDistinguisher, r.RIBType, r.PeerASN = router, rd, rib, 64500
	r.PeerType = types.PeerTypeGlobal
	if rd != 0 {
		r.PeerType = types.PeerTypeRD
	}
	if rib == types.LocRIB {
		r.PeerType = types.PeerTypeLocRIB
	}
	return r
}

// A withdraw-all reports, at detach time, the peer instances it detached
// and how many routes of each: inbound (or Loc-RIB) and Adj-RIB-Out apart,
// a peer's owned and unowned routes together, in a fixed order. The counts
// do not change as routes are re-announced while the removal runs.
func TestRemovalInstances(t *testing.T) {
	tbl := New()
	router := netip.MustParseAddr("192.0.2.1")
	p := netip.MustParseAddr("10.20.0.5")
	q := netip.MustParseAddr("10.20.0.6")
	zero := netip.IPv4Unspecified()
	const rd = 0x0000_fde8_00000064
	for i := range 5 {
		tbl.Insert(instRoute(router, p, 0, types.AdjRIBInPre, i, 1))
	}
	for i := range 2 {
		tbl.Insert(instRoute(router, p, 0, types.AdjRIBInPost, i, 1))
	}
	for i := range 3 {
		tbl.Insert(instRoute(router, p, 0, types.AdjRIBOutPre, i, 1))
	}
	tbl.Restore([]*types.Route{instRoute(router, p, 0, types.AdjRIBInPre, 9, 0)}) // unowned: a peer-down takes it too
	for i := range 4 {
		tbl.Insert(instRoute(router, q, rd, types.AdjRIBInPre, i, 1))
	}
	for i := range 2 {
		tbl.Insert(instRoute(router, q, rd, types.AdjRIBOutPost, i, 1)) // q's only other routes are Adj-RIB-Out
	}
	tbl.Insert(instRoute(router, netip.MustParseAddr("10.20.0.7"), 0, types.AdjRIBOutPre, 0, 1)) // Adj-RIB-Out only
	for i := range 6 {
		tbl.Insert(instRoute(router, zero, rd, types.LocRIB, i, 1))
	}

	// Peer Down of p: Adj-RIB-In pre and post (owned and unowned) and
	// Adj-RIB-Out, one instance.
	rm := tbl.DetachPeer(types.NewPeerRef(router, 0, p), 1, types.AdjRIBInPre)
	got := rm.Instances()
	if len(got) != 1 || got[0].Peer != types.NewPeerRef(router, 0, p) || got[0].LocRIB || got[0].Routes != 8 ||
		got[0].AdjRIBOut != 3 || got[0].PeerASN != 64500 || got[0].PeerType != types.PeerTypeGlobal {
		t.Fatalf("Peer Down instances %+v, want p with 8 inbound, 3 Adj-RIB-Out, AS64500", got)
	}
	// Re-announced while the removal is pending: still counted, as it was
	// detached first, and kept.
	tbl.Insert(instRoute(router, p, 0, types.AdjRIBInPre, 0, 1))
	if n := rm.Apply(); n != 10 || rm.Instances()[0].Routes != 8 {
		t.Errorf("removed %d (want 10), count now %d (want 8)", n, rm.Instances()[0].Routes)
	}

	// A Peer Down with nothing left to remove has no instance.
	if got := tbl.DetachPeer(types.NewPeerRef(router, 0, netip.MustParseAddr("10.99.0.1")), 1, types.AdjRIBInPre).Instances(); len(got) != 0 {
		t.Errorf("empty Peer Down instances %+v", got)
	}

	// Session end: every instance the session owns, ordered by
	// distinguisher, address, then Loc-RIB.
	got = tbl.DetachSession(1).Instances()
	want := []DetachedInstance{
		{Peer: types.NewPeerRef(router, 0, p), Routes: 1, PeerASN: 64500, PeerType: types.PeerTypeGlobal},
		{Peer: types.NewPeerRef(router, 0, netip.MustParseAddr("10.20.0.7")), AdjRIBOut: 1, PeerASN: 64500, PeerType: types.PeerTypeGlobal},
		{Peer: types.NewPeerRef(router, rd, zero), LocRIB: true, Routes: 6, PeerASN: 64500, PeerType: types.PeerTypeLocRIB},
		{Peer: types.NewPeerRef(router, rd, q), Routes: 4, AdjRIBOut: 2, PeerASN: 64500, PeerType: types.PeerTypeRD},
	}
	if len(got) != len(want) {
		t.Fatalf("session end instances %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("instance %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}
