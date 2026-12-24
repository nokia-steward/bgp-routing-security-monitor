package routetable

import (
	"context"
	"slices"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// A route not validated yet (empty SecurityPosture) is indexed, counted and
// found as pending, without pending being stored on it; once validated it is
// listed under its posture only, and a withdrawal leaves no pending entry.
func TestPendingPostureIndex(t *testing.T) {
	tbl := New()
	r := makeRoute("192.0.2.1", "198.51.100.0/24", []uint32{64501, 64500})
	tbl.Insert(r)
	key := r.Key()

	if got := postureListings(tbl, key); !slices.Equal(got, []types.SecurityPosture{types.PosturePending}) {
		t.Fatalf("unvalidated route listed under %v, want [pending]", got)
	}
	if got := tbl.CountByPosture()[types.PosturePending]; got != 1 {
		t.Errorf("CountByPosture()[pending] = %d, want 1", got)
	}
	if got := tbl.GetByPosture(types.PosturePending); len(got) != 1 {
		t.Errorf("GetByPosture(pending) = %d routes, want 1", len(got))
	}
	if got := tbl.Get(key).SecurityPosture; got != "" {
		t.Errorf("stored posture %q, want empty: pending is never stored", got)
	}
	for _, ribs := range []types.RIBSet{0, types.RIBSetOf(types.AdjRIBInPre, types.AdjRIBInPost)} { // indexed, scanned
		got, err := tbl.ListRoutes(context.Background(), Filter{Posture: string(types.PosturePending), RIBs: ribs})
		if err != nil || len(got) != 1 {
			t.Errorf("ListRoutes(pending, ribs %v) = %d routes, %v; want 1", ribs, len(got), err)
		}
	}

	if !tbl.Replace(r, revalidatedCopy(r, types.PostureSecured)) {
		t.Fatal("Replace failed")
	}
	if got := postureListings(tbl, key); !slices.Equal(got, []types.SecurityPosture{types.PostureSecured}) {
		t.Errorf("validated route listed under %v, want [secured]", got)
	}
	if got := tbl.CountByPosture()[types.PosturePending]; got != 0 {
		t.Errorf("CountByPosture()[pending] after validation = %d, want 0", got)
	}

	r2 := makeRoute("192.0.2.1", "203.0.113.0/24", []uint32{64501, 64502})
	tbl.Insert(r2)
	tbl.Withdraw(r2.Key())
	if got := postureListings(tbl, r2.Key()); len(got) != 0 {
		t.Errorf("withdrawn route still listed under %v", got)
	}
}
