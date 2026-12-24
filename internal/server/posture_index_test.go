package server

import (
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// checkPostureIndex checks the posture index against the table: every
// default-view route is listed under exactly one posture, its own
// (types.PostureOf, so pending if not validated yet); the per-posture
// counts add up to the default view's route count; and raven_routes_total's
// counts (routeCounts) agree, posture by posture.
func checkPostureIndex(t *testing.T, s *Server, step string, want map[types.SecurityPosture]uint64) {
	t.Helper()
	byRIB := s.table.CountByRIB()
	var total uint64
	for _, rib := range types.DefaultView.RIBs() {
		total += byRIB[rib]
	}

	counts := s.table.CountByPosture()
	var sum uint64
	for p, n := range counts {
		if !types.IsPosture(p) {
			t.Errorf("%s: index key %q is not a posture", step, p)
		}
		if n == 0 {
			t.Errorf("%s: index keeps an empty entry for %s", step, p)
		}
		sum += n
	}
	if sum != total {
		t.Errorf("%s: posture counts add up to %d, default view holds %d (%v)", step, sum, total, counts)
	}

	seen := map[types.RouteKey]types.SecurityPosture{}
	for _, p := range types.Postures() {
		listed := s.table.GetByPosture(p)
		if uint64(len(listed)) != counts[p] {
			t.Errorf("%s: %s lists %d routes, counts %d: a key of a route no longer there", step, p, len(listed), counts[p])
		}
		for _, r := range listed {
			if got := types.PostureOf(r); got != p {
				t.Errorf("%s: %s listed under %s, its posture is %s (stale entry)", step, r.Prefix, p, got)
			}
			if prev, dup := seen[r.Key()]; dup {
				t.Errorf("%s: %s listed under %s and %s", step, r.Prefix, prev, p)
			}
			seen[r.Key()] = p
		}
	}

	metric := map[types.SecurityPosture]uint64{}
	for k, n := range s.routeCounts() {
		if types.DefaultView.Has(k.rib) {
			metric[types.SecurityPosture(k.posture)] += uint64(n)
		}
	}
	for _, p := range types.Postures() {
		if counts[p] != want[p] {
			t.Errorf("%s: %s = %d, want %d", step, p, counts[p], want[p])
		}
		if metric[p] != counts[p] {
			t.Errorf("%s: raven_routes_total %s = %d, index %d", step, p, metric[p], counts[p])
		}
	}
}

// A route in the table before it is validated is pending; once a pass
// validates it, it leaves the pending entry and is listed under its posture
// only; a VRP change moves it again; a withdrawal removes it from the index.
// Throughout, the per-posture counts add up to the default view's routes.
func TestPostureIndexLifecycle(t *testing.T) {
	s := newTestServer(t)
	a := routerRoute(routerA, "1.1.1.0/24") // origin 13335
	b := routerRoute(routerA, "9.9.9.0/24")
	loc := routerRoute(routerA, "1.1.1.0/24")
	loc.RIBType = types.LocRIB
	post := routerRoute(routerA, "1.1.1.0/24") // outside the default view
	post.RIBType = types.AdjRIBInPost

	for _, r := range []types.Route{a, b, loc, post} {
		s.table.Insert(&r) // not validated
	}
	checkPostureIndex(t, s, "inserted unvalidated", map[types.SecurityPosture]uint64{types.PosturePending: 3})

	s.RequestRevalidationDelta(store.FullDelta())
	revalidateNow(t, s)
	checkPostureIndex(t, s, "validated", map[types.SecurityPosture]uint64{types.PostureUnverified: 3})
	if got := s.table.Get(post.Key()); got == nil || got.SecurityPosture != types.PostureUnverified {
		t.Errorf("adj-rib-in-post route not validated: %+v", got)
	}

	v := types.VRP{Prefix: netip.MustParsePrefix("1.1.1.0/24"), ASN: 13335, MaxLength: 24}
	s.vrpStore.AddVRP(v)
	s.vrpStore.RebuildIndex()
	s.RequestRevalidationDelta(&store.Delta{VRPAnnounced: []types.VRP{v}})
	revalidateNow(t, s)
	checkPostureIndex(t, s, "VRP announced", map[types.SecurityPosture]uint64{
		types.PostureOriginOnly: 2, types.PostureUnverified: 1})

	wrong := types.VRP{Prefix: netip.MustParsePrefix("1.1.1.0/24"), ASN: 64999, MaxLength: 24}
	s.vrpStore.RemoveVRP(v)
	s.vrpStore.AddVRP(wrong)
	s.vrpStore.RebuildIndex()
	s.RequestRevalidationDelta(&store.Delta{VRPAnnounced: []types.VRP{wrong}, VRPWithdrawn: []types.VRP{v}})
	revalidateNow(t, s)
	checkPostureIndex(t, s, "VRP replaced", map[types.SecurityPosture]uint64{
		types.PostureOriginInvalid: 2, types.PostureUnverified: 1})

	// A BMP re-announcement is validated before it is inserted.
	s.ingestRoute(b, 1, 1)
	checkPostureIndex(t, s, "re-announced", map[types.SecurityPosture]uint64{
		types.PostureOriginInvalid: 2, types.PostureUnverified: 1})

	// An unvalidated route next to validated ones, then withdrawn.
	c := routerRoute(routerA, "8.8.8.0/24")
	s.table.Insert(&c)
	checkPostureIndex(t, s, "one more unvalidated", map[types.SecurityPosture]uint64{
		types.PostureOriginInvalid: 2, types.PostureUnverified: 1, types.PosturePending: 1})
	s.table.Withdraw(c.Key())
	s.table.Withdraw(a.Key())
	checkPostureIndex(t, s, "withdrawn", map[types.SecurityPosture]uint64{
		types.PostureOriginInvalid: 1, types.PostureUnverified: 1})
	s.table.Withdraw(loc.Key())
	s.table.Withdraw(b.Key())
	s.table.Withdraw(post.Key())
	checkPostureIndex(t, s, "empty", nil)
}
