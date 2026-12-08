package impact

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Default list sizes (rtr.impact.top and the top lists' counters).
const DefaultTop = 10

// Config sizes a Collector's output.
type Config struct {
	// Top is how many entries by_peer, top_prefixes, top_origin_asns and
	// top_vrps show; 0 means DefaultTop.
	Top int
	// TopKCounters is how many keys each top list's counter tracks; 0
	// means DefaultTopKCounters.
	TopKCounters int
}

func (c Config) top() int {
	if c.Top > 0 {
		return c.Top
	}
	return DefaultTop
}

func (c Config) counters() int {
	if c.TopKCounters > 0 {
		return c.TopKCounters
	}
	return DefaultTopKCounters
}

// Resolver names what a record refers to by owner or address.
type Resolver interface {
	// CacheID is the cache_id of the cache whose client is owner o; ""
	// if none.
	CacheID(o store.Owner) string
	// RouterName is a monitored router's BMP sysName; "" if none.
	RouterName(router netip.Addr) string
	// VRFName is the VRF name of the peer instance with distinguisher rd
	// on router (vrf.Resolver.Name): a configured name, global for 0, or
	// "" when none names it.
	VRFName(router netip.Addr, rd uint64) string
}

// PassStats is a finished revalidation pass's counters
// (validation.Revalidation).
type PassStats struct {
	Full                                                   bool
	Candidates, Revalidated, Changed, Skipped, ASPAScanned int
	Took                                                   time.Duration
}

// Collector follows one revalidation pass for the RTR updates it covers. Add
// takes each route the pass changed; Finish makes the records. Not safe for
// concurrent use: raven serve's ingest loop, the route table's single
// writer, owns it.
type Collector struct {
	cfg Config
	ups []*pending
}

// pending is one update of the pass and what the pass changed for it.
type pending struct {
	up   *store.Update
	full bool
	// The update's dirty set, to attribute a change when the pass covers
	// several updates: the masked prefixes of its VRPs and its ASPA
	// customers (store.Delta).
	prefixes map[netip.Prefix]struct{}
	aspa     map[uint32]struct{}
	agg      *aggregate
	shared   map[int]struct{} // the other updates it shared a change with
}

// NewCollector starts collecting for the deltas of a pass. Deltas without
// an Update (a revalidation no RTR update asked for) get no record.
func NewCollector(cfg Config, deltas []*store.Delta) *Collector {
	c := &Collector{cfg: cfg}
	for _, d := range deltas {
		if d == nil || d.Update == nil {
			continue
		}
		p := &pending{up: d.Update, full: d.Full, agg: newAggregate(cfg.counters()), shared: map[int]struct{}{}}
		if !d.Full {
			p.prefixes = make(map[netip.Prefix]struct{})
			for _, pf := range d.VRPPrefixes() {
				p.prefixes[pf] = struct{}{}
			}
			p.aspa = make(map[uint32]struct{}, len(d.ASPACustomers))
			for _, a := range d.ASPACustomers {
				p.aspa[a] = struct{}{}
			}
		}
		c.ups = append(c.ups, p)
	}
	return c
}

// Updates is how many updates the collector makes records for.
func (c *Collector) Updates() int {
	if c == nil {
		return 0
	}
	return len(c.ups)
}

// Add counts one route the pass changed: old as the table held it,
// updated as it holds it now. The caller has established that its ROV
// state, ASPA state or posture changed.
func (c *Collector) Add(old, updated *types.Route) {
	if c == nil || len(c.ups) == 0 {
		return
	}
	if len(c.ups) == 1 {
		c.ups[0].agg.add(old, updated)
		return
	}
	var hit []int
	for i, p := range c.ups {
		if p.covers(updated) {
			hit = append(hit, i)
		}
	}
	if len(hit) == 0 {
		// No update's dirty set selects the route (it can't: the pass
		// revalidated it because one did), so it can't be told apart:
		// it counts for every update, shared.
		for i := range c.ups {
			hit = append(hit, i)
		}
	}
	for _, i := range hit {
		c.ups[i].agg.add(old, updated)
		for _, j := range hit {
			if j != i {
				c.ups[i].shared[j] = struct{}{}
			}
		}
	}
}

// covers reports whether the update's dirty set selects r: a full update
// every route, an incremental one a route under one of its VRPs' prefixes
// or with one of its ASPA customers in the AS_PATH. The same predicates
// chose the pass's candidates (validation.Engine.NewDeltaRevalidation).
func (p *pending) covers(r *types.Route) bool {
	if p.full {
		return true
	}
	if len(p.prefixes) > 0 {
		addr := r.Prefix.Addr()
		for l := r.Prefix.Bits(); l >= 0; l-- {
			if _, ok := p.prefixes[netip.PrefixFrom(addr, l).Masked()]; ok {
				return true
			}
		}
	}
	if len(p.aspa) > 0 {
		for _, a := range r.ASPath {
			if _, ok := p.aspa[a]; ok {
				return true
			}
		}
	}
	return false
}

// Finish makes the pass's records, one per update, in the order the
// updates came. cachesCompared, if not nil, says how many other caches had
// synced when an update came.
func (c *Collector) Finish(pass PassStats, now time.Time, res Resolver, cachesCompared func(*store.Update) int) []Record {
	if c == nil {
		return nil
	}
	out := make([]Record, 0, len(c.ups))
	for i, p := range c.ups {
		r := newRecord(p.up, now, res)
		if cachesCompared != nil {
			r.Masked.CachesCompared = cachesCompared(p.up)
		}
		r.Impact = p.agg.impact(c.cfg.top(), res)
		r.Impact.Pass = Pass{Mode: "incremental", Candidates: pass.Candidates, Revalidated: pass.Revalidated,
			Changed: pass.Changed, SkippedSuperseded: pass.Skipped, ASPAScanned: pass.ASPAScanned, TookNs: pass.Took.Nanoseconds()}
		if pass.Full {
			r.Impact.Pass.Mode = "full"
		}
		r.Impact.Attribution, r.Impact.SharedWith = AttributionExact, []string{}
		if len(c.ups) > 1 {
			for j, q := range c.ups {
				if j != i {
					r.Impact.SharedWith = append(r.Impact.SharedWith, q.up.ID())
				}
			}
			if len(p.shared) > 0 {
				r.Impact.Attribution = AttributionShared
			}
		}
		out = append(out, r)
	}
	return out
}

// newRecord fills a record's update and records parts.
func newRecord(u *store.Update, now time.Time, res Resolver) Record {
	r := Record{
		SchemaVersion: SchemaVersion, UpdateID: u.ID(), Cause: u.Cause, CacheID: u.CacheID,
		SessionID: u.SessionID, PreviousSessionID: u.PreviousSessionID, SessionChanged: u.SessionChanged(),
		SerialFrom: u.SerialFrom, SerialTo: u.SerialTo, ProtocolVersion: u.ProtocolVersion,
		EndOfDataAt: u.EndOfDataAt, RevalidatedAt: now.UTC(), AnomalyWindow: WindowIncluded,
	}
	switch {
	case u.SyncType == "":
		r.AnomalyWindow = WindowNotApplicable
	case u.FullSyncReason != "":
		st, reason := u.SyncType, u.FullSyncReason
		r.SyncType, r.FullSyncReason = &st, &reason
		r.AnomalyWindow = WindowExcludedFullSync
	default:
		st := u.SyncType
		r.SyncType = &st
	}
	if u.FingerprintFrom != "" {
		fp := u.FingerprintFrom
		r.Records.DataFingerprintFrom = &fp
	}
	ch := &u.Changes
	r.Records.DataFingerprintTo = u.FingerprintTo
	r.Records.VRP = VRPRecords{
		Announced: ch.VRPAdded, Withdrawn: ch.VRPRemoved, TotalBefore: u.VRPTotalBefore, TotalAfter: u.VRPTotalAfter,
		AnnouncedItems: vrpItems(ch.VRPAddedItems), WithdrawnItems: vrpItems(ch.VRPRemovedItems),
		ItemsTruncated: len(ch.VRPAddedItems) < ch.VRPAdded || len(ch.VRPRemovedItems) < ch.VRPRemoved,
	}
	r.Records.ASPA = ASPARecords{
		Added: ch.ASPAAdded, Changed: ch.ASPAChanged, Removed: ch.ASPARemoved,
		TotalBefore: u.ASPATotalBefore, TotalAfter: u.ASPATotalAfter, Items: []ASPAItem{},
		ItemsTruncated: len(ch.ASPAItems) < ch.ASPAAdded+ch.ASPAChanged+ch.ASPARemoved,
	}
	for _, a := range ch.ASPAItems {
		r.Records.ASPA.Items = append(r.Records.ASPA.Items, ASPAItem{
			CustomerASN: a.CustomerASN, Change: a.Change, ProvidersAdded: nonNil(a.ProvidersAdded),
			ProvidersRemoved: nonNil(a.ProvidersRemoved), ProvidersBeforeCount: a.ProvidersBeforeCount,
			ProvidersAfterCount: a.ProvidersAfterCount,
		})
	}
	r.Masked = Masked{
		VRPWithdrawnStillHeld: ch.VRPRemovedHeld, VRPAnnouncedAlreadyHeld: ch.VRPAddedHeld, ASPAMasked: ch.ASPAMasked,
		Items:          []MaskedItem{},
		ItemsTruncated: len(ch.MaskedItems) < ch.VRPRemovedHeld+ch.VRPAddedHeld+ch.ASPAMasked,
	}
	for _, m := range ch.MaskedItems {
		it := MaskedItem{Kind: m.Kind, HeldBy: holders(m.Holders, res)}
		if m.Kind == store.MaskedASPA {
			it.CustomerASN = m.CustomerASN
		} else {
			v := vrpItem(m.VRP)
			it.VRP = &v
		}
		r.Masked.Items = append(r.Masked.Items, it)
	}
	return r
}

// SnapshotHolder names the Unowned holder of a masked record: data restored
// from a snapshot that no cache has replaced yet.
const SnapshotHolder = "snapshot"

func holders(mask uint64, res Resolver) []string {
	out := []string{}
	for o := store.Owner(0); o < store.MaxOwners; o++ {
		if mask&(uint64(1)<<o) == 0 {
			continue
		}
		if o == store.Unowned {
			out = append(out, SnapshotHolder)
			continue
		}
		id := ""
		if res != nil {
			id = res.CacheID(o)
		}
		if id == "" {
			id = "owner-" + strconv.Itoa(int(o))
		}
		out = append(out, id)
	}
	return out
}

func nonNil(a []uint32) []uint32 {
	if a == nil {
		return []uint32{}
	}
	return a
}

func vrpItem(v types.VRP) VRP {
	return VRP{Prefix: v.Prefix.String(), ASN: v.ASN, MaxLength: v.MaxLength}
}

func vrpItems(vs []types.VRP) []VRP {
	out := make([]VRP, 0, len(vs))
	for _, v := range vs {
		out = append(out, vrpItem(v))
	}
	return out
}

// ---- aggregation ----

type transKey struct{ dim, from, to string }

// peerKey is one peer on one router, in one instance: the same address in
// two VRFs, or every VRF's Loc-RIB on one router (all at the zero
// address), is that many peers.
type peerKey struct {
	router, peer netip.Addr
	rd           uint64
	asn          uint32
}

type peerAgg struct {
	routes   int
	peerType uint8
	byRIB    map[string]int
	trans    map[transKey]int
}

type prefixKey struct {
	prefix netip.Prefix
	origin uint32
}

type vrpKey struct {
	vrp       types.VRP
	announced bool
}

// aggregate is what a pass changed for one update. Transitions, classes and
// peers are exact: they are bounded by the states and the peers. The top
// lists are bounded counters (topK).
type aggregate struct {
	routes, defaultView int
	classes             Classes
	trans               map[transKey]int
	peers               map[peerKey]*peerAgg
	prefixes            *topK[prefixKey, []string]
	vrps                *topK[vrpKey, struct{}]
	origins             *topK[uint32, struct{}]
}

func newAggregate(counters int) *aggregate {
	return &aggregate{
		trans:    map[transKey]int{},
		peers:    map[peerKey]*peerAgg{},
		prefixes: newTopK[prefixKey, []string](counters),
		vrps:     newTopK[vrpKey, struct{}](counters),
		origins:  newTopK[uint32, struct{}](counters),
	}
}

func (a *aggregate) add(old, upd *types.Route) {
	a.routes++
	if types.DefaultView.Has(upd.RIBType) {
		a.defaultView++
	}
	ts := transitionsOf(old, upd)
	for _, t := range ts {
		a.trans[t]++
	}
	cl := Classify(old, upd)
	a.classes.CoverageLost += b2i(cl.CoverageLost > 0)
	a.classes.NewlyInvalid += b2i(cl.NewlyInvalid > 0)
	a.classes.CoverageGained += b2i(cl.CoverageGained > 0)
	a.classes.InvalidCleared += b2i(cl.InvalidCleared > 0)

	pk := peerKey{upd.Router.Unmap(), upd.PeerAddr.Unmap(), upd.PeerDistinguisher, upd.PeerASN}
	pa := a.peers[pk]
	if pa == nil {
		pa = &peerAgg{peerType: upd.PeerType, byRIB: map[string]int{}, trans: map[transKey]int{}}
		a.peers[pk] = pa
	}
	pa.routes++
	pa.byRIB[upd.RIBType.String()]++
	for _, t := range ts {
		pa.trans[t]++
	}

	origin := upd.OriginASN()
	a.prefixes.Add(prefixKey{upd.Prefix, origin}, 1, func(labels *[]string) {
		for _, t := range ts {
			if l := t.label(); !slices.Contains(*labels, l) {
				*labels = append(*labels, l)
			}
		}
	})
	a.origins.Add(origin, 1, nil)

	// The VRPs that left or joined the route's covering set
	// (ROV.MatchedVRPs, the store's covering list; none for not_found).
	for _, v := range old.ROV.MatchedVRPs {
		if !slices.Contains(upd.ROV.MatchedVRPs, v) {
			a.vrps.Add(vrpKey{v, false}, 1, nil)
		}
	}
	for _, v := range upd.ROV.MatchedVRPs {
		if !slices.Contains(old.ROV.MatchedVRPs, v) {
			a.vrps.Add(vrpKey{v, true}, 1, nil)
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (t transKey) label() string { return t.dim + ":" + t.from + "->" + t.to }

func (a *aggregate) impact(top int, res Resolver) Impact {
	im := Impact{
		RoutesChanged: a.routes, DefaultViewRoutesChanged: a.defaultView, Classes: a.classes,
		Transitions: transitionList(a.trans),
		TopVRPs:     []VRPImpact{}, ByPeer: []PeerImpact{}, TopPrefixes: []PrefixImpact{}, TopOriginASNs: []ASNImpact{},
	}
	for _, e := range a.vrps.Top(top, func(x, y vrpKey) int {
		if c := types.CompareVRPs(x.vrp, y.vrp); c != 0 {
			return c
		}
		return cmp.Compare(b2i(x.announced), b2i(y.announced))
	}) {
		change := "withdrawn"
		if e.key.announced {
			change = "announced"
		}
		im.TopVRPs = append(im.TopVRPs, VRPImpact{VRP: vrpItem(e.key.vrp), Change: change, Routes: e.count})
	}
	for _, e := range a.prefixes.Top(top, func(x, y prefixKey) int {
		if c := x.prefix.Addr().Compare(y.prefix.Addr()); c != 0 {
			return c
		}
		if c := cmp.Compare(x.prefix.Bits(), y.prefix.Bits()); c != 0 {
			return c
		}
		return cmp.Compare(x.origin, y.origin)
	}) {
		im.TopPrefixes = append(im.TopPrefixes, PrefixImpact{Prefix: e.key.prefix.String(), OriginASN: e.key.origin,
			Routes: e.count, Transitions: e.val})
	}
	for _, e := range a.origins.Top(top, cmp.Compare[uint32]) {
		im.TopOriginASNs = append(im.TopOriginASNs, ASNImpact{ASN: e.key, Routes: e.count})
	}
	keys := make([]peerKey, 0, len(a.peers))
	for k := range a.peers {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y peerKey) int {
		if c := cmp.Compare(a.peers[y].routes, a.peers[x].routes); c != 0 {
			return c
		}
		if c := x.router.Compare(y.router); c != 0 {
			return c
		}
		if c := cmp.Compare(types.FormatRD(x.rd), types.FormatRD(y.rd)); c != 0 {
			return c
		}
		if c := x.peer.Compare(y.peer); c != 0 {
			return c
		}
		return cmp.Compare(x.asn, y.asn)
	})
	// by_peer is the top peers overall; peersByVRF the top peers of each
	// VRF, for ForVRFs; by_vrf every VRF's count.
	im.top, im.peersByVRF, im.vrfCut = top, map[string][]PeerImpact{}, map[string]bool{}
	vrfRoutes := map[string]int{}
	for _, k := range keys {
		pa := a.peers[k]
		name := vrfName(res, k.router, k.rd)
		label := name
		if label == "" {
			label = vrfUnnamed
		}
		vrfRoutes[label] += pa.routes
		inTop := len(im.ByPeer) < top
		inVRF := len(im.peersByVRF[label]) < top
		if !inTop {
			im.ListsTruncated = true
		}
		if !inVRF {
			im.vrfCut[label] = true
		}
		if !inTop && !inVRF {
			continue
		}
		pi := PeerImpact{Router: k.router.String(), VRF: name, PeerDistinguisher: types.FormatRD(k.rd),
			PeerType: types.PeerTypeName(pa.peerType), Peer: k.peer.String(), PeerASN: k.asn,
			RoutesChanged: pa.routes, ByRIB: pa.byRIB, Transitions: transitionList(pa.trans)}
		if res != nil {
			pi.RouterName = res.RouterName(k.router)
		}
		if inTop {
			im.ByPeer = append(im.ByPeer, pi)
		}
		if inVRF {
			im.peersByVRF[label] = append(im.peersByVRF[label], pi)
		}
	}
	im.ByVRF = make([]VRFImpact, 0, len(vrfRoutes))
	for v, n := range vrfRoutes {
		im.ByVRF = append(im.ByVRF, VRFImpact{VRF: v, Routes: n})
	}
	slices.SortFunc(im.ByVRF, func(x, y VRFImpact) int {
		if c := cmp.Compare(y.Routes, x.Routes); c != 0 {
			return c
		}
		return cmp.Compare(x.VRF, y.VRF)
	})
	if a.prefixes.Len() > top || a.origins.Len() > top || a.vrps.Len() > top {
		im.ListsTruncated = true
	}
	im.TopListsApproximate = a.prefixes.Approximate() || a.origins.Approximate() || a.vrps.Approximate()
	return im
}

func transitionList(m map[transKey]int) []Transition {
	out := make([]Transition, 0, len(m))
	for k, n := range m {
		out = append(out, Transition{Dimension: k.dim, From: k.from, To: k.to, Routes: n})
	}
	slices.SortFunc(out, func(a, b Transition) int {
		if c := cmp.Compare(dimOrder(a.Dimension), dimOrder(b.Dimension)); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Routes, a.Routes); c != 0 {
			return c
		}
		if c := cmp.Compare(a.From, b.From); c != 0 {
			return c
		}
		return cmp.Compare(a.To, b.To)
	})
	return out
}

func dimOrder(d string) int {
	switch d {
	case DimensionROV:
		return 0
	case DimensionASPA:
		return 1
	}
	return 2
}

// vrfUnnamed is the by_vrf label of the instances no configured VRF names
// (vrf.Unnamed; impact does not import the vrf package).
const vrfUnnamed = "unnamed"

// vrfName is the VRF name of an instance as res gives it; without res,
// global for distinguisher 0 and "" for any other.
func vrfName(res Resolver, router netip.Addr, rd uint64) string {
	if res != nil {
		return res.VRFName(router, rd)
	}
	if rd == 0 {
		return "global"
	}
	return ""
}
