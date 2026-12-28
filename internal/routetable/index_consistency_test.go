package routetable

import (
	"cmp"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Every index must agree with a scan of the table after any sequence of
// announcements, re-announcements by the same or another session,
// revalidations, withdrawals and withdraw-alls, a half-applied one included.
func TestIndexesAgreeWithScan(t *testing.T) {
	const steps = 20_000
	rng := rand.New(rand.NewPCG(1, 2))
	postures := []types.SecurityPosture{
		"", types.PostureSecured, types.PostureOriginOnly, types.PostureOriginInvalid, types.PosturePathSuspect,
	}
	ribs := []types.RIBType{types.AdjRIBInPre, types.AdjRIBInPost, types.LocRIB}
	origins := []uint32{0, 64496, 64497, 64498}

	random := func() *types.Route {
		r := &types.Route{
			PeerAddr:        netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + rng.IntN(3))}),
			Prefix:          netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, byte(rng.IntN(12)), 0}), 24),
			PathID:          uint32(rng.IntN(2)),
			RIBType:         ribs[rng.IntN(len(ribs))],
			SecurityPosture: postures[rng.IntN(len(postures))],
			OwnerSession:    uint64(rng.IntN(3)),
		}
		if o := origins[rng.IntN(len(origins))]; o != 0 {
			r.ASPath = []uint32{64500, o}
		}
		return r
	}

	tbl := New()
	var pending []*Removal
	for step := range steps {
		r := random()
		held := tbl.Get(r.Key())
		switch op := rng.IntN(100); {
		case op < 50:
			tbl.Insert(r)
		case op < 55 && held != nil:
			tbl.Insert(held)
		case op < 75 && held != nil:
			tbl.Replace(held, revalidatedCopy(held, r.SecurityPosture))
		case op < 90:
			tbl.WithdrawFromSession(r.Key(), r.OwnerSession)
		case op < 92:
			pending = append(pending, tbl.DetachPeer(r.Peer(), r.OwnerSession, r.RIBType))
		case op < 93:
			pending = append(pending, tbl.DetachSession(r.OwnerSession))
		case len(pending) > 0:
			if _, done := pending[0].Step(1 + rng.IntN(5)); done {
				pending = pending[1:]
			}
		}
		if step%20 == 0 || step == steps-1 {
			checkIndexes(t, tbl, origins, postures)
			if t.Failed() {
				t.Fatalf("indexes wrong after step %d", step)
			}
		}
	}
}

func checkIndexes(t *testing.T, tbl *Table, origins []uint32, postures []types.SecurityPosture) {
	t.Helper()
	all := types.RIBSetOf(types.AdjRIBInPre, types.AdjRIBInPost, types.LocRIB)
	byPrefix := map[netip.Prefix][]*types.Route{}
	byOrigin := map[uint32][]*types.Route{}
	byPosture := map[types.SecurityPosture][]*types.Route{}
	counts := map[types.SecurityPosture]uint64{}
	perPeer := map[PeerPosture]int64{}
	for _, r := range tbl.All() {
		byPrefix[r.Prefix] = append(byPrefix[r.Prefix], r)
		byOrigin[r.OriginASN()] = append(byOrigin[r.OriginASN()], r)
		// Every RIB, pending for a route not validated yet.
		perPeer[PeerPosture{Peer: r.Peer(), RIB: r.RIBType, Posture: types.PostureOf(r)}]++
		// The posture index lists a route not validated yet as pending.
		if types.DefaultView.Has(r.RIBType) {
			p := types.PostureOf(r)
			byPosture[p] = append(byPosture[p], r)
			counts[p]++
		}
	}
	same := func(index string, got, want []*types.Route) {
		t.Helper()
		if !slices.Equal(byKey(got), byKey(want)) {
			t.Errorf("%s: index gives %d routes, scan %d, or not the same ones", index, len(got), len(want))
		}
	}
	for i := range 12 {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, byte(i), 0}), 24)
		same("prefix "+p.String(), tbl.GetByPrefixIn(p, all), byPrefix[p])
	}
	for _, o := range origins {
		if o != 0 {
			same("origin", tbl.GetByOriginASNIn(o, all), byOrigin[o])
		}
	}
	for _, p := range postures {
		if p == "" {
			p = types.PosturePending
		}
		same("posture "+string(p), tbl.GetByPosture(p), byPosture[p])
	}
	if got := tbl.CountByPosture(); !maps.Equal(got, counts) {
		t.Errorf("CountByPosture = %v, scan %v", got, counts)
	}
	if got := tbl.PeerPostureCounts(); !maps.Equal(got, perPeer) {
		t.Errorf("PeerPostureCounts = %v, scan %v", got, perPeer)
	}
}

// byKey sorts routes in place, so two lists of the same routes compare equal.
func byKey(routes []*types.Route) []*types.Route {
	slices.SortFunc(routes, func(a, b *types.Route) int {
		return cmp.Or(a.PeerAddr.Compare(b.PeerAddr), a.Prefix.Addr().Compare(b.Prefix.Addr()),
			cmp.Compare(a.PathID, b.PathID), cmp.Compare(a.RIBType, b.RIBType))
	})
	return routes
}
