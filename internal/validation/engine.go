package validation

import (
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/metrics"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/peergroup"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/aspa"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/rov"
	"log/slog"
)

// Engine annotates routes with ROV (and later ASPA) validation results.
type Engine struct {
	rovAnnotator  *rov.Annotator
	aspaAnnotator *aspa.Annotator
	aspaSelector  *aspa.Selector
	vrpStore      *store.VRPStore
	table         *routetable.Table
	log           *slog.Logger

	// aspaCount holds raven_aspa_validations_total's series, indexed by
	// procedure, source and state, resolved once so counting allocates
	// nothing. The NotEvaluated entries are nil: no verification ran.
	aspaCount [2][5][5]prometheus.Counter

	// Whether ROV and ASPA run for a route is two facts, each with one
	// owner, never folded into one another:
	//
	//   - the switch: validation.rov and validation.aspa (rovOff, aspaOff,
	//     set from config), overridden per peer by its peer groups
	//     (groups). Off, the check is not run: NotEvaluated.
	//   - ASPA data (aspaNoData): whether some RTR cache has synced at
	//     protocol version 2, set by raven serve as caches sync. Without
	//     it, ASPA is on but has nothing to verify against: Unknown.
	//
	// Ingest, revalidation, the API's VRP trace (ExplainROV), explain and
	// snapshot restore all read them here.
	rovOff, aspaOff atomic.Bool
	aspaNoData      atomic.Bool

	// groups resolves each route's peer to its peer-group profile
	// (SetPeerGroups); nil puts every route under validation.*. Set once
	// before validation starts.
	groups *peergroup.Matcher

	// routerName names a router for metric labels (SetRouterNamer); nil
	// labels by address. Set once before validation starts.
	routerName func(netip.Addr) string
}

// ROVReasonDisabled is the ROV Reason of a route with ROV switched off for
// its peer: validation.rov false, or rov: false in its peer groups.
const ROVReasonDisabled = "ROV disabled"

// rovNotEvaluated is the ROV result of every route ROV is off for.
var rovNotEvaluated = types.ROVResult{State: types.ROVNotEvaluated, Reason: ROVReasonDisabled}

// SetROVEnabled turns ROV on or off (validation.rov) for peers whose peer
// groups do not set rov. Off, routes get ROV NotEvaluated and ASPA still
// runs. Safe from any goroutine; raven serve sets it once, before ingest
// starts.
func (e *Engine) SetROVEnabled(on bool) { e.rovOff.Store(!on) }

// ROVEnabled reports validation.rov: whether ROV runs for peers whose peer
// groups do not set rov.
func (e *Engine) ROVEnabled() bool { return !e.rovOff.Load() }

// SetPeerGroups sets the peer-groups matcher. Call it before routes are
// validated; nil (the default) puts every route under validation.*.
func (e *Engine) SetPeerGroups(m *peergroup.Matcher) { e.groups = m }

// Profile returns the peer-group profile of route's peer: the groups it
// matched and the settings they supply. The zero Profile when no group
// matches.
//
// A Loc-RIB route has no neighbor address (RFC 9069): it matches on its
// router, VRF and neighbor AS, the first AS of the verified path
// (VerificationPath), as the ASPA procedure is chosen.
func (e *Engine) Profile(route *types.Route) peergroup.Profile {
	if e.groups == nil {
		return peergroup.Profile{}
	}
	if route.RIBType != types.LocRIB {
		return e.groups.ForPeer(route.Peer(), route.PeerASN)
	}
	v, _ := VerificationPath(route)
	var neighbor uint32
	if len(v.ASPath) > 0 {
		neighbor = v.ASPath[0]
	}
	return e.groups.ForLocRIB(route.Router, route.PeerDistinguisher, neighbor)
}

// rovOn reports whether ROV runs for a route with profile p.
func (e *Engine) rovOn(p peergroup.Profile) bool {
	on, _ := p.ROV.Resolve(!e.rovOff.Load())
	return on
}

// validateROV is route's ROV result: the VRP store's verdict, or
// NotEvaluated while ROV is off for its peer.
func (e *Engine) validateROV(route *types.Route) types.ROVResult {
	return e.validateROVFor(route, e.Profile(route))
}

func (e *Engine) validateROVFor(route *types.Route, p peergroup.Profile) types.ROVResult {
	if !e.rovOn(p) {
		return rovNotEvaluated
	}
	return e.rovAnnotator.ValidateAs(route, substitution(route, p))
}

// ExplainROV lists the VRPs covering route, for the API's VRP trace. It
// reports false, and no explanation, while ROV is off for route's peer: a
// route ROV was not run on has no trace.
func (e *Engine) ExplainROV(route *types.Route) (rov.Explanation, bool) {
	p := e.Profile(route)
	if !e.rovOn(p) {
		return rov.Explanation{}, false
	}
	return e.rovAnnotator.ExplainAs(route, substitution(route, p)), true
}

// Reasons ASPA verification is not run (ASPAResult.Reason).
const (
	// ASPAReasonDisabled: ASPA is switched off for the route's peer:
	// validation.aspa false, or aspa: false in its peer groups.
	ASPAReasonDisabled = "ASPA disabled"
	// ASPAReasonNoData: no RTR cache has synced at protocol version 2,
	// the first with ASPA. Without ASPA data a path of one AS would still
	// verify as Valid and make its posture path-only or secured.
	ASPAReasonNoData = "no ASPA data (no RTR v2 session)"
)

// SetASPAEnabled turns ASPA on or off (validation.aspa) for peers whose
// peer groups do not set aspa. Off, routes get ASPA NotEvaluated. Safe from
// any goroutine; raven serve sets it once, before ingest starts.
func (e *Engine) SetASPAEnabled(on bool) { e.aspaOff.Store(!on) }

// ASPAEnabled reports validation.aspa.
func (e *Engine) ASPAEnabled() bool { return !e.aspaOff.Load() }

// ASPAUsed reports whether ASPA runs for any peer: validation.aspa is on,
// or a peer group turns it on. raven serve tracks ASPA data (SetASPAData)
// exactly when it does, so a peer with ASPA on is never left without it.
func (e *Engine) ASPAUsed() bool { return e.ASPAEnabled() || e.groups.TurnsASPAOn() }

// SetASPAData records whether there is ASPA data to verify against: some
// RTR cache has synced at protocol version 2. Without it, routes whose
// peers have ASPA on get ASPA Unknown (ASPAReasonNoData). It reports
// whether that changed anything; the caller revalidates the table if so.
// A new Engine has data. Safe from any goroutine.
func (e *Engine) SetASPAData(available bool) (changed bool) {
	return e.aspaNoData.Swap(!available) != !available
}

// ASPAData reports whether there is ASPA data to verify against.
func (e *Engine) ASPAData() bool { return !e.aspaNoData.Load() }

// NewEngine creates a validation engine. sel picks each route's ASPA
// procedure; nil selects upstream for every route.
func NewEngine(vrpStore *store.VRPStore, aspaStore *store.ASPAStore, sel *aspa.Selector, table *routetable.Table, log *slog.Logger) *Engine {
	e := &Engine{
		rovAnnotator:  rov.NewAnnotator(vrpStore),
		aspaAnnotator: aspa.NewAnnotator(aspaStore),
		aspaSelector:  sel,
		vrpStore:      vrpStore,
		table:         table,
		log:           log.With("subsystem", "validation"),
	}
	for p := range e.aspaCount {
		for src := range e.aspaCount[p] {
			for st := range e.aspaCount[p][src] {
				if types.ASPAState(st) == types.ASPANotEvaluated {
					continue // no verification ran: never counted
				}
				e.aspaCount[p][src][st] = metrics.ASPAValidationsTotal.WithLabelValues(
					types.ASPAProcedure(p).String(),
					types.ASPAProcedureSource(src).String(),
					types.ASPAState(st).String())
			}
		}
	}
	return e
}

// ValidateRoute performs ROV and ASPA on a single route and updates its
// annotations. Called by the ingest pipeline for each new route; revalidation
// runs the same annotate, so both pick the ASPA procedure the same way.
func (e *Engine) ValidateRoute(route *types.Route) {
	route.ROV, route.ASPA, route.SecurityPosture = e.annotate(route)
	if route.ASPA.LeadingLocalASStripped {
		// Counted here, once per announcement; revalidation (Revalidated)
		// re-derives the flag without counting.
		metrics.BMPLeadingLocalASStrippedTotal.WithLabelValues(e.routerLabel(route.Router)).Inc()
	}
}

// SetRouterNamer sets how the engine names a router in metric labels: its
// BMP sysName, or "" for none, in which case the address is used. Call it
// before routes are validated.
func (e *Engine) SetRouterNamer(name func(netip.Addr) string) { e.routerName = name }

// routerLabel is the router label of a metric: the router's sysName, or its
// address when it has none (as raven_bmp_session_state has it).
func (e *Engine) routerLabel(router netip.Addr) string {
	if e.routerName != nil {
		if n := e.routerName(router); n != "" {
			return n
		}
	}
	return router.String()
}

// aspaNotVerifiedOutbound is the ASPA Reason on Adj-RIB-Out routes.
const aspaNotVerifiedOutbound = "not ASPA-verified: Adj-RIB-Out (outbound) route; ASPA verification applies to routes received from a neighbor"

// annotate runs ROV and ASPA for route against the current stores without
// changing it.
func (e *Engine) annotate(route *types.Route) (types.ROVResult, types.ASPAResult, types.SecurityPosture) {
	return e.annotateInto(route, nil)
}

// Trace is a route's validation worked out again against the stores as they
// are now, with how each part reached its result, for raven explain. It is
// built by the code validation runs, so it cannot disagree with it; nothing
// in it is stored on the route.
type Trace struct {
	ROV types.ROVResult
	// ROVRun is false while ROV is off (ROV is then NotEvaluated).
	ROVRun bool
	// ROVExplanation splits Covering as rov.Explain does. Covering and
	// CoveringOwners (each VRP's owner mask) come from one published index,
	// the one ROV was decided against.
	ROVExplanation rov.Explanation
	Covering       []types.VRP
	CoveringOwners []uint64

	// Profile is the route's peer-group profile: the groups its peer
	// matched and which group supplied rov, aspa and neighbor-role. Explain
	// shows where each setting came from.
	Profile peergroup.Profile
	// ROVOn and ASPAOn are whether each check is switched on for the
	// route, from its peer groups or validation.*.
	ROVOn, ASPAOn bool
	// Selection is the ASPA procedure the route's peer gets, and where it
	// came from, whether or not ASPA ran; zero for an Adj-RIB-Out route.
	Selection aspa.Selection

	ASPA types.ASPAResult
	// ASPARun is false when ASPA was not verified: an Adj-RIB-Out route,
	// or no ASPA data or ASPA off (ASPA.Reason says which). ASPATrace and
	// Verified are set only when it ran.
	ASPARun   bool
	ASPATrace aspa.Trace
	// Verified is the route as ASPA verified it (VerificationPath).
	Verified *types.Route
	// ASPADefault is aspa-default-procedure as configured.
	ASPADefault string

	Posture types.PostureDerivation
}

// Trace validates route again against the current stores, without changing
// it or counting it in any metric, and says how.
func (e *Engine) Trace(route *types.Route) Trace {
	var tr Trace
	tr.ROV, tr.ASPA, _ = e.annotateInto(route, &tr)
	tr.Posture = types.DerivePosture(tr.ROV.State, tr.ASPA.State)
	tr.ASPADefault = e.aspaSelector.DefaultSetting()
	return tr
}

// annotateInto is annotate, recording into tr unless it is nil. With tr
// nil it is validation's path, counting in raven_aspa_validations_total;
// with tr set (Trace) nothing is counted.
func (e *Engine) annotateInto(route *types.Route, tr *Trace) (types.ROVResult, types.ASPAResult, types.SecurityPosture) {
	prof := e.Profile(route)
	aspaOn, _ := prof.ASPA.Resolve(!e.aspaOff.Load())
	if tr != nil {
		tr.Profile, tr.ROVOn, tr.ASPAOn = prof, e.rovOn(prof), aspaOn
		if !route.RIBType.IsAdjRIBOut() {
			v, _ := VerificationPath(route)
			tr.Selection = e.selection(route, v, prof)
		}
	}
	// ROV
	var rovRes types.ROVResult
	if tr == nil {
		rovRes = e.validateROVFor(route, prof)
	} else {
		rovRes = e.traceROV(route, prof, tr)
	}
	if route.RIBType.IsAdjRIBOut() {
		// An Adj-RIB-Out route is one the router sends, not one it
		// received. ASPA verification (upstream or downstream) is defined
		// for a route received from a neighbour, by the neighbour's
		// relationship to the verifier, so it says nothing meaningful
		// here. ROV, about the prefix's origin, still applies.
		a := types.ASPAResult{State: types.ASPAUnverifiable, Reason: aspaNotVerifiedOutbound}
		return rovRes, a, types.ComputePosture(rovRes.State, a.State)
	}
	if !aspaOn || e.aspaNoData.Load() {
		// ASPA switched off for this peer (validation.aspa or its peer
		// groups): NotEvaluated. Or on, with nothing to verify against:
		// Unknown, as for a path no ASPA covers, rather than Valid paths
		// of one AS. Neither is counted in raven_aspa_validations_total:
		// no verification ran.
		a := types.ASPAResult{State: types.ASPAUnknown, Reason: ASPAReasonNoData}
		if !aspaOn {
			a = types.ASPAResult{State: types.ASPANotEvaluated, Reason: ASPAReasonDisabled}
		}
		_, a.LeadingLocalASStripped = VerificationPath(route)
		return rovRes, a, types.ComputePosture(rovRes.State, a.State)
	}
	// ASPA, with the procedure for the peer the route was learned from, on
	// the path without the router's own AS in front (VerificationPath).
	v, stripped := VerificationPath(route)
	sel := e.selection(route, v, prof)
	var a types.ASPAResult
	if tr == nil {
		a = e.aspaAnnotator.ValidateSelection(v, sel)
	} else {
		a, tr.ASPATrace = e.aspaAnnotator.TraceSelection(v, sel)
		tr.ASPARun, tr.Verified = true, v
	}
	a.LeadingLocalASStripped = stripped
	if tr == nil && int(a.Procedure) < len(e.aspaCount) && int(a.ProcedureSource) < len(e.aspaCount[0]) && a.State != types.ASPANotEvaluated && int(a.State) < len(e.aspaCount[0][0]) {
		e.aspaCount[a.Procedure][a.ProcedureSource][a.State].Inc()
	}
	// Combined posture
	return rovRes, a, types.ComputePosture(rovRes.State, a.State)
}

// traceROV is validateROV for Trace: against the covering VRPs and their
// owner masks from one published index.
func (e *Engine) traceROV(route *types.Route, p peergroup.Profile, tr *Trace) types.ROVResult {
	if !e.rovOn(p) {
		return rovNotEvaluated
	}
	var covering []types.VRP
	var owners []uint64
	if e.vrpStore != nil {
		covering, owners = e.vrpStore.FindCoveringOwners(route.Prefix)
	}
	tr.ROVRun, tr.Covering, tr.CoveringOwners = true, covering, owners
	sub := substitution(route, p)
	tr.ROVExplanation = rov.ExplainCoveringAs(route, covering, sub)
	return rov.ValidateCoveringAs(route, covering, sub)
}

// selection picks the ASPA procedure for route, v being route as
// VerificationPath gives it and p its peer-group profile (see
// aspa.Selector for the precedence).
//
// A Loc-RIB route has no neighbor address (RFC 9069), so its procedure
// comes from the neighbor AS, the first AS of the verified path: an
// aspa-peers asn entry, then its peer groups' neighbor-role, then
// aspa-default-procedure. The neighbor-AS check does not apply.
//
// A peer group's neighbor-role does not apply to an iBGP peer (its AS is
// the router's own), which has no BGP Role either. Neither enables the
// neighbor-AS check while the router's AS is not known. An aspa-peers entry
// applies in both cases. For a best path learned over iBGP the first AS is the
// neighbor of the border router that learned it, not of this router; the
// procedure is chosen for that AS all the same.
func (e *Engine) selection(route, v *types.Route, p peergroup.Profile) aspa.Selection {
	g := aspa.Group{Name: p.NeighborRole.Group, Role: p.NeighborRole.Role}
	if route.RIBType != types.LocRIB {
		if route.LocalASN != 0 && route.PeerASN == route.LocalASN {
			// A wide group also matches iBGP peers, which have no neighbor
			// role: an iBGP peer does not add its AS, so the neighbor-AS
			// check would fail every route. An aspa-peers entry still applies.
			g = aspa.Group{}
		}
		sel := e.aspaSelector.Select(g, route.NeighborRole, route.PeerAddr, route.PeerASN)
		if route.LocalASN == 0 && (sel.Source == types.ASPASourcePeerGroup || sel.Source == types.ASPASourceBGPRole) {
			// The router's AS is not known (a route restored from a
			// snapshot, a Peer Up without a readable OPEN), so an iBGP peer
			// cannot be told apart: keep the role's procedure, but not the
			// neighbor-AS check, which would fail every iBGP route.
			sel.NeighborCheck = false
		}
		return sel
	}
	var neighbor uint32
	if len(v.ASPath) > 0 {
		neighbor = v.ASPath[0]
	}
	return e.aspaSelector.SelectASN(g, neighbor)
}

// VerificationPath returns route as ASPA verifies it, and whether its
// AS_PATH lost a leading copy of the monitored router's own AS (LocalASN).
// The route itself is not changed: it keeps its path as received.
//
// FRR 10.2 puts the router's own AS first in the AS_PATHs it reports over
// BMP. A path starting with it would have verification check the hop from
// the neighbor into the router itself, an edge the draft never verifies
// (§5.1), and fail the neighbor-AS check on every route. So:
//
//   - Loc-RIB: every leading copy is removed. LocalASN is the Loc-RIB
//     header's Peer AS (RFC 9069).
//   - Adj-RIB-In, pre- and post-policy: the first AS is removed when it is
//     the router's AS from the Peer Up's sent OPEN and the peer is eBGP
//     (its AS is not the router's). An eBGP neighbor puts its own AS first,
//     so the router's AS cannot lead a path it sent. Over iBGP the
//     router's AS is the peer's too, and nothing is removed.
//   - Adj-RIB-Out, and any route whose local AS is not known: nothing.
func VerificationPath(route *types.Route) (*types.Route, bool) {
	switch route.RIBType {
	case types.LocRIB:
		return withoutLeadingAS(route, route.LocalASN, 0)
	case types.AdjRIBInPre, types.AdjRIBInPost:
		if route.PeerASN == route.LocalASN {
			return route, false // iBGP
		}
		return withoutLeadingAS(route, route.LocalASN, 1)
	}
	return route, false
}

// withoutLeadingAS returns a copy of route whose AS_PATH no longer starts
// with asn, and true; or route's own pointer and false if the path does not
// start with asn in an AS_SEQUENCE (or asn is 0). At most limit copies are
// removed, every leading copy if limit is 0: on Loc-RIB one would remain a
// hop of its own after prepends are collapsed.
func withoutLeadingAS(route *types.Route, asn uint32, limit int) (*types.Route, bool) {
	if limit <= 0 {
		limit = len(route.ASPath)
	}
	if asn == 0 || len(route.ASPath) == 0 || route.ASPath[0] != asn {
		return route, false
	}
	raw := route.ASPathRaw
	if len(raw) == 0 {
		// No segments (a route restored from a snapshot): the flattened
		// path alone.
		cp := *route
		for n := 0; n < limit && len(cp.ASPath) > 0 && cp.ASPath[0] == asn; n++ {
			cp.ASPath = cp.ASPath[1:]
		}
		return &cp, true
	}
	// The copies counted are in the leading AS_SEQUENCE segments only, so
	// the flattened path, which lists the segments' ASes in order, loses
	// exactly as many.
	var stripped []types.ASSegment
	n := 0
	for i, seg := range raw {
		if seg.Type != types.ASSegmentSequence {
			stripped = append(stripped, raw[i:]...)
			break
		}
		k := 0
		for n+k < limit && k < len(seg.ASNs) && seg.ASNs[k] == asn {
			k++
		}
		n += k
		if k < len(seg.ASNs) {
			stripped = append(stripped, types.ASSegment{Type: seg.Type, ASNs: seg.ASNs[k:]})
			stripped = append(stripped, raw[i+1:]...)
			break
		}
		// The whole segment went. Once the limit is reached, the next
		// segment is kept whole (k stays 0 there).
	}
	if n == 0 {
		return route, false
	}
	cp := *route
	cp.ASPath = cp.ASPath[n:]
	cp.ASPathRaw = stripped
	return &cp, true
}

// Revalidated re-runs validation on route against the current VRP and ASPA
// stores and reports whether any annotation changed; if so, it returns an
// updated copy. route itself is not modified: routes in the table are read
// concurrently and must never change in place. A route whose results did not
// change is not copied.
func (e *Engine) Revalidated(route *types.Route) (types.Route, bool) {
	var ann types.Route
	ann.ROV, ann.ASPA, ann.SecurityPosture = e.annotate(route)
	if sameValidation(route, &ann) {
		return types.Route{}, false
	}
	cp := *route
	cp.ROV, cp.ASPA, cp.SecurityPosture = ann.ROV, ann.ASPA, ann.SecurityPosture
	return cp, true
}

// sameValidation reports whether a and b carry the same validation results.
func sameValidation(a, b *types.Route) bool {
	if a.SecurityPosture != b.SecurityPosture ||
		a.ROV.State != b.ROV.State || a.ROV.Code != b.ROV.Code || a.ROV.Reason != b.ROV.Reason ||
		a.ROV.ValidatedOrigin != b.ROV.ValidatedOrigin ||
		!slices.Equal(a.ROV.MatchedVRPs, b.ROV.MatchedVRPs) ||
		a.ASPA.State != b.ASPA.State || a.ASPA.Procedure != b.ASPA.Procedure ||
		a.ASPA.ProcedureSource != b.ASPA.ProcedureSource || a.ASPA.Reason != b.ASPA.Reason ||
		a.ASPA.LeadingLocalASStripped != b.ASPA.LeadingLocalASStripped ||
		!slices.Equal(a.ASPA.HopDetails, b.ASPA.HopDetails) {
		return false
	}
	fa, fb := a.ASPA.FailingHop, b.ASPA.FailingHop
	return (fa == nil) == (fb == nil) && (fa == nil || *fa == *fb)
}

// Revalidation is one pass re-running validation after the VRP or ASPA store
// changed. It is applied a chunk at a time by the Route Table's single writer
// (the ingest loop), between ingest events.
//
// A full pass revalidates every route in the table. An incremental pass
// revalidates only the routes an RTR delta can affect (ARCHITECTURE.md §2.2):
// for each changed VRP prefix, the routes at or more specific than it, found
// through the prefix index; and, if any ASPA record changed, the routes whose
// AS_PATH holds one of the changed customer ASNs, found by a scan that reads
// routes in place and keeps only those that match.
//
// A route whose results changed is replaced by a revalidated copy, and only
// if the table still holds that route; one withdrawn or re-announced since
// the pass read it is skipped, since a re-announcement was validated on
// ingest against the current stores. Routes added after the delta's store
// changes were likewise validated against the changed stores, so a pass that
// does not see them misses nothing.
type Revalidation struct {
	e    *Engine
	Full bool

	// Full pass.
	scan *routetable.Scan

	// Incremental pass: the routes under the changed VRP prefixes first,
	// then the ASPA scan's matches that were not among them.
	vrpKeys  []types.RouteKey
	vrpSet   map[types.RouteKey]struct{}
	aspaScan *routetable.MatchScan
	pending  []*types.Route

	Candidates int // routes the delta selected (a full pass: every route checked)
	Checked    int // routes revalidated
	Changed    int // routes replaced with new results
	Skipped    int // routes with new results gone or replaced before they could be applied

	ASPAScanned  int           // routes the ASPA scan examined
	ASPAScanTime time.Duration // time spent in the ASPA scan

	// OnChange, if set, is called with each route the pass replaced and its
	// replacement, on the goroutine running Step, after the table holds the
	// replacement. It must not block: Step runs on the table's single writer.
	OnChange func(old, updated *types.Route)
}

// NewRevalidation starts a full revalidation pass over the table.
func (e *Engine) NewRevalidation() *Revalidation {
	return &Revalidation{e: e, Full: true, scan: e.table.NewScan()}
}

// NewDeltaRevalidation starts a pass revalidating the routes d can affect, or
// a full pass if d is Full or nil.
func (e *Engine) NewDeltaRevalidation(d *store.Delta) *Revalidation {
	if d == nil || d.Full {
		return e.NewRevalidation()
	}
	rv := &Revalidation{e: e, vrpSet: make(map[types.RouteKey]struct{})}
	for _, p := range d.VRPPrefixes() {
		e.table.KeysWithin(p, func(k types.RouteKey) {
			if _, ok := rv.vrpSet[k]; !ok {
				rv.vrpSet[k] = struct{}{}
				rv.vrpKeys = append(rv.vrpKeys, k)
			}
		})
	}
	rv.Candidates = len(rv.vrpKeys)
	if len(d.ASPACustomers) > 0 {
		rv.aspaScan = e.table.NewMatchScan(pathContainsAny(d.ASPACustomers))
	}
	return rv
}

// pathContainsAny returns a predicate reporting whether a route's AS_PATH
// holds any of asns. It reads the route in place.
func pathContainsAny(asns []uint32) func(*types.Route) bool {
	if len(asns) <= 16 {
		return func(r *types.Route) bool {
			for _, a := range r.ASPath {
				if slices.Contains(asns, a) {
					return true
				}
			}
			return false
		}
	}
	set := make(map[uint32]struct{}, len(asns))
	for _, a := range asns {
		set[a] = struct{}{}
	}
	return func(r *types.Route) bool {
		for _, a := range r.ASPath {
			if _, ok := set[a]; ok {
				return true
			}
		}
		return false
	}
}

// Step revalidates up to budget routes, or reads one shard for the ASPA scan,
// and reports whether the pass is done.
func (rv *Revalidation) Step(budget int) bool {
	if rv.Full {
		routes := rv.scan.Next(budget)
		for _, r := range routes {
			rv.Candidates++
			rv.revalidate(r)
		}
		return len(routes) < budget
	}
	for ; budget > 0; budget-- {
		switch {
		case len(rv.pending) > 0:
			r := rv.pending[0]
			rv.pending = rv.pending[1:]
			rv.revalidate(r)
		case len(rv.vrpKeys) > 0:
			k := rv.vrpKeys[0]
			rv.vrpKeys = rv.vrpKeys[1:]
			if r := rv.e.table.Get(k); r != nil {
				rv.revalidate(r)
			}
		case rv.aspaScan != nil:
			// One shard is this step's work.
			rv.stepASPAScan()
			return false
		default:
			return true
		}
	}
	return len(rv.pending) == 0 && len(rv.vrpKeys) == 0 && rv.aspaScan == nil
}

// stepASPAScan reads the next shard and queues its matches that the VRP part
// of the pass did not already cover.
func (rv *Revalidation) stepASPAScan() {
	start := time.Now()
	matched, examined, done := rv.aspaScan.Next()
	for _, r := range matched {
		if _, ok := rv.vrpSet[r.Key()]; ok {
			continue
		}
		rv.pending = append(rv.pending, r)
		rv.Candidates++
	}
	rv.ASPAScanned += examined
	rv.ASPAScanTime += time.Since(start)
	if done {
		rv.aspaScan = nil
	}
}

// revalidate re-runs validation on r, a route the table held when the pass
// read it, and replaces it if a result changed.
func (rv *Revalidation) revalidate(r *types.Route) {
	rv.Checked++
	updated, changed := rv.e.Revalidated(r)
	if !changed {
		return
	}
	if rv.e.table.Replace(r, &updated) {
		rv.Changed++
		if rv.OnChange != nil {
			rv.OnChange(r, &updated)
		}
	} else {
		rv.Skipped++
	}
}

// RestoreROVReason fills in the ROV reason of a route restored from a
// snapshot, which keeps only the ROV state (#61): its code, reason text and
// matched VRPs, from the current VRP store. It changes route only if
// validating it now gives the state it was restored with, and reports
// whether it did; a route whose state no longer holds is left for the
// revalidation that follows the next RTR sync. route must not be in the
// table yet: routes in the table are never modified in place.
func (e *Engine) RestoreROVReason(route *types.Route) bool {
	res := e.validateROV(route)
	if res.State != route.ROV.State {
		return false
	}
	route.ROV = res
	return true
}
