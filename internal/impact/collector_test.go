package impact

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

var (
	edge     = netip.MustParseAddr("172.20.20.2")
	upstream = netip.MustParseAddr("172.20.20.5")
	hijack   = types.VRP{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: 65000, MaxLength: 24}
)

type names struct{}

func (names) CacheID(o store.Owner) string {
	return map[store.Owner]string{1: "rpki-a:3323", 2: "rpki-b:3323"}[o]
}
func (names) VRFName(_ netip.Addr, rd uint64) string {
	if rd == 0 {
		return "global"
	}
	return ""
}

func (names) RouterName(r netip.Addr) string {
	return map[netip.Addr]string{edge: "edge", upstream: "upstream"}[r]
}

func rt(router netip.Addr, peer string, rib types.RIBType, prefix string, path ...uint32) *types.Route {
	return &types.Route{Router: router, PeerAddr: netip.MustParseAddr(peer), PeerASN: path[0], RIBType: rib,
		Prefix: netip.MustParsePrefix(prefix), ASPath: path}
}

// with returns a copy of r with the given states.
func with(r *types.Route, rov types.ROVState, aspa types.ASPAState, p types.SecurityPosture, matched ...types.VRP) *types.Route {
	c := *r
	c.ROV = types.ROVResult{State: rov, MatchedVRPs: matched}
	c.ASPA = types.ASPAResult{State: aspa}
	c.SecurityPosture = p
	return &c
}

func upd(id uint16, serial uint32) *store.Update {
	prev := serial - 1
	sess := id
	return &store.Update{Cause: store.UpdateCauseRTR, CacheID: "rpki-a:3323", Owner: 1, SessionID: id,
		PreviousSessionID: &sess, SerialFrom: &prev, SerialTo: serial, SyncType: "incremental",
		EndOfDataAt: time.Unix(1_800_000_000, 0).UTC(), FingerprintFrom: "aa", FingerprintTo: "bb"}
}

// Case 1 of the design, as the lab ran it: the SLURM withdrawal of
// 192.0.2.0/24 AS65000 turned the hijack's two routes from Invalid to
// NotFound. That is coverage lost, not an improvement, and the withdrawn VRP
// is the record that moved them.
func TestCollectorHijackROAWithdrawn(t *testing.T) {
	u := upd(3933, 4)
	u.Changes = store.Changes{VRPRemoved: 1, VRPRemovedItems: []types.VRP{hijack}}
	d := &store.Delta{VRPWithdrawn: []types.VRP{hijack}, Update: u}
	c := NewCollector(Config{}, []*store.Delta{d})

	e := rt(edge, "10.0.0.1", types.AdjRIBInPre, "192.0.2.0/24", 65001, 65000, 64496)
	up := rt(upstream, "10.0.1.1", types.AdjRIBInPost, "192.0.2.0/24", 65000, 64496)
	c.Add(with(e, types.ROVInvalid, types.ASPAUnknown, types.PostureOriginInvalid, hijack),
		with(e, types.ROVNotFound, types.ASPAUnknown, types.PostureUnverified))
	c.Add(with(up, types.ROVInvalid, types.ASPAValid, types.PostureOriginInvalid, hijack),
		with(up, types.ROVNotFound, types.ASPAValid, types.PosturePathOnly))

	recs := c.Finish(PassStats{Candidates: 2, Revalidated: 2, Changed: 2, Took: time.Millisecond}, time.Now(), names{}, nil)
	if len(recs) != 1 {
		t.Fatalf("%d records, want 1", len(recs))
	}
	r := recs[0]
	im := r.Impact
	if r.UpdateID != "rpki-a:3323/3933/4" || *r.SyncType != "incremental" || r.FullSyncReason != nil ||
		r.AnomalyWindow != WindowIncluded || *r.Records.DataFingerprintFrom != "aa" {
		t.Errorf("record head = %+v", r)
	}
	if im.RoutesChanged != 2 || im.DefaultViewRoutesChanged != 1 || im.Attribution != AttributionExact {
		t.Errorf("routes %d (default view %d), attribution %s", im.RoutesChanged, im.DefaultViewRoutesChanged, im.Attribution)
	}
	if im.Classes != (Classes{CoverageLost: 2}) {
		t.Errorf("classes = %+v, want coverage_lost 2 only", im.Classes)
	}
	want := []Transition{{"rov", "invalid", "not_found", 2}, {"posture", "origin-invalid", "path-only", 1},
		{"posture", "origin-invalid", "unverified", 1}}
	if !slices.Equal(im.Transitions, want) {
		t.Errorf("transitions = %+v, want %+v", im.Transitions, want)
	}
	if len(im.TopVRPs) != 1 || im.TopVRPs[0].Change != "withdrawn" || im.TopVRPs[0].Routes != 2 ||
		im.TopVRPs[0].VRP != (VRP{"192.0.2.0/24", 65000, 24}) {
		t.Errorf("top_vrps = %+v", im.TopVRPs)
	}
	if len(im.ByPeer) != 2 || im.ByPeer[0].RouterName != "edge" || im.ByPeer[0].ByRIB["adj-rib-in-pre"] != 1 {
		t.Errorf("by_peer = %+v", im.ByPeer)
	}
	if len(im.TopPrefixes) != 1 || im.TopPrefixes[0].Routes != 2 || im.TopPrefixes[0].OriginASN != 64496 ||
		len(im.TopOriginASNs) != 1 || im.TopListsApproximate || im.ListsTruncated {
		t.Errorf("top lists = %+v %+v", im.TopPrefixes, im.TopOriginASNs)
	}
	if v := r.Records.VRP; v.Withdrawn != 1 || len(v.WithdrawnItems) != 1 || v.ItemsTruncated {
		t.Errorf("records = %+v", v)
	}
}

func TestClassify(t *testing.T) {
	r := &types.Route{}
	for _, tc := range []struct {
		ro, ru types.ROVState
		ao, au types.ASPAState
		want   Classes
	}{
		{types.ROVValid, types.ROVNotFound, 0, 0, Classes{CoverageLost: 1}},
		{types.ROVInvalid, types.ROVNotFound, 0, 0, Classes{CoverageLost: 1}},
		{types.ROVNotFound, types.ROVInvalid, 0, 0, Classes{NewlyInvalid: 1}},
		{types.ROVNotFound, types.ROVValid, 0, 0, Classes{CoverageGained: 1}},
		{types.ROVInvalid, types.ROVValid, 0, 0, Classes{InvalidCleared: 1}},
		{types.ROVValid, types.ROVValid, types.ASPAValid, types.ASPAUnknown, Classes{CoverageLost: 1}},
		{types.ROVValid, types.ROVValid, types.ASPAUnknown, types.ASPAInvalid, Classes{NewlyInvalid: 1}},
		// Both dimensions: the route counts once in each class.
		{types.ROVValid, types.ROVNotFound, types.ASPAValid, types.ASPAInvalid, Classes{CoverageLost: 1, NewlyInvalid: 1}},
	} {
		if got := Classify(with(r, tc.ro, tc.ao, ""), with(r, tc.ru, tc.au, "")); got != tc.want {
			t.Errorf("%v→%v, %v→%v: %+v, want %+v", tc.ro, tc.ru, tc.ao, tc.au, got, tc.want)
		}
	}
}

// A pass that covers two updates attributes each change to the update whose
// dirty set selects the route: exactly when one does, to both (shared) when
// both do.
func TestCollectorAttribution(t *testing.T) {
	a := upd(7, 2)
	b := upd(9, 5)
	b.CacheID, b.Owner = "rpki-b:3323", 2
	vA := types.VRP{Prefix: netip.MustParsePrefix("198.51.100.0/24"), ASN: 1, MaxLength: 24}
	vB := types.VRP{Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASN: 2, MaxLength: 24}
	dA := &store.Delta{VRPWithdrawn: []types.VRP{vA}, Update: a}
	dB := &store.Delta{VRPWithdrawn: []types.VRP{vB}, ASPACustomers: []uint32{65010}, Update: b}
	c := NewCollector(Config{}, []*store.Delta{dA, dB})

	onlyA := rt(edge, "10.0.0.1", types.LocRIB, "198.51.100.0/25", 65000, 1)
	both := rt(edge, "10.0.0.1", types.LocRIB, "198.51.100.0/24", 65000, 65010, 1) // A's prefix, B's ASPA customer
	c.Add(with(onlyA, types.ROVValid, 0, "", vA), with(onlyA, types.ROVNotFound, 0, ""))
	c.Add(with(both, types.ROVValid, 0, "", vA), with(both, types.ROVNotFound, 0, ""))

	recs := c.Finish(PassStats{}, time.Now(), names{}, func(*store.Update) int { return 1 })
	if len(recs) != 2 {
		t.Fatalf("%d records", len(recs))
	}
	ra, rb := recs[0], recs[1]
	if ra.Impact.RoutesChanged != 2 || rb.Impact.RoutesChanged != 1 {
		t.Errorf("routes: A %d, B %d; want 2 and 1", ra.Impact.RoutesChanged, rb.Impact.RoutesChanged)
	}
	if ra.Impact.Attribution != AttributionShared || rb.Impact.Attribution != AttributionShared ||
		!slices.Equal(ra.Impact.SharedWith, []string{b.ID()}) || ra.Masked.CachesCompared != 1 {
		t.Errorf("attribution: A %s %v, B %s", ra.Impact.Attribution, ra.Impact.SharedWith, rb.Impact.Attribution)
	}

	// Two updates whose changes don't overlap stay exact.
	c = NewCollector(Config{}, []*store.Delta{dA, dB})
	c.Add(with(onlyA, types.ROVValid, 0, "", vA), with(onlyA, types.ROVNotFound, 0, ""))
	recs = c.Finish(PassStats{}, time.Now(), names{}, nil)
	if recs[0].Impact.Attribution != AttributionExact || recs[1].Impact.RoutesChanged != 0 {
		t.Errorf("disjoint: %+v / %+v", recs[0].Impact, recs[1].Impact)
	}
}

// The top lists come from bounded counters: past their size they are
// approximate, and the record says so.
func TestCollectorTopListsApproximate(t *testing.T) {
	u := upd(1, 2)
	u.SyncType, u.FullSyncReason = "full", store.FullSyncReconnect
	c := NewCollector(Config{Top: 3, TopKCounters: 4}, []*store.Delta{{Full: true, Update: u}})
	for i := range 10 {
		r := rt(edge, "10.0.0.1", types.AdjRIBInPre, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16).String(), 65000, uint32(100+i))
		c.Add(with(r, types.ROVValid, 0, ""), with(r, types.ROVNotFound, 0, ""))
	}
	r := c.Finish(PassStats{Full: true}, time.Now(), names{}, nil)[0]
	if !r.Impact.TopListsApproximate || !r.Impact.ListsTruncated || len(r.Impact.TopPrefixes) != 3 {
		t.Errorf("impact = %+v", r.Impact)
	}
	if r.AnomalyWindow != WindowExcludedFullSync || *r.FullSyncReason != "reconnect" || r.Impact.Pass.Mode != "full" {
		t.Errorf("full sync record = %+v", r)
	}
	if r.Impact.RoutesChanged != 10 || r.Impact.Classes.CoverageLost != 10 {
		t.Errorf("counts are exact whatever the lists: %+v", r.Impact)
	}
}

// Masked changes name their holders by cache_id, and snapshot data as
// "snapshot"; truncated item lists say so.
func TestRecordMasked(t *testing.T) {
	u := upd(1, 2)
	u.Changes = store.Changes{VRPRemoved: 3, VRPRemovedItems: []types.VRP{hijack}, VRPRemovedHeld: 2,
		MaskedItems: []store.MaskedChange{{Kind: store.MaskedVRPWithdrawn, VRP: hijack, Holders: 1<<2 | 1<<store.Unowned}}}
	r := NewCollector(Config{}, []*store.Delta{{Update: u}}).Finish(PassStats{}, time.Now(), names{}, nil)[0]
	m := r.Masked
	if m.VRPWithdrawnStillHeld != 2 || !m.ItemsTruncated || len(m.Items) != 1 ||
		!slices.Equal(m.Items[0].HeldBy, []string{SnapshotHolder, "rpki-b:3323"}) || !r.Records.VRP.ItemsTruncated {
		t.Errorf("masked = %+v, records truncated %v", m, r.Records.VRP.ItemsTruncated)
	}
}

// A delta no RTR update made gets no record.
func TestCollectorNoUpdate(t *testing.T) {
	c := NewCollector(Config{}, []*store.Delta{store.FullDelta(), nil})
	if c.Updates() != 0 {
		t.Fatal("records for deltas without an Update")
	}
	c.Add(&types.Route{}, &types.Route{ROV: types.ROVResult{State: types.ROVValid}})
	if recs := c.Finish(PassStats{}, time.Now(), nil, nil); len(recs) != 0 {
		t.Fatalf("records = %+v", recs)
	}
}
