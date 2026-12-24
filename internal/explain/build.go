package explain

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/aspa"
)

// Engine is the validation engine as explain uses it.
type Engine interface {
	Trace(*types.Route) validation.Trace
}

// ASPARecords is the ASPA store as explain uses it.
type ASPARecords interface {
	GetRecord(customerASN uint32) *store.ASPARecord
	OwnerProviders(customerASN uint32) map[store.Owner][]uint32
}

// CacheDirectory lists the RTR caches (rtr.Registry). Every cache_id explain
// reports comes from it, so from rtr.Client.CacheID.
type CacheDirectory interface {
	Caches() []rtr.CacheInfo
}

// Builder explains routes against the engine and stores as they are now.
type Builder struct {
	Engine Engine
	ASPA   ASPARecords    // nil: no provider sets or ASPA attribution
	Caches CacheDirectory // nil: no cache is named
}

// Explain says why route has its annotations. routerName is its router's
// sysName, "" if unknown; now is the evaluation time, from which data ages
// are measured.
func (b *Builder) Explain(route *types.Route, routerName string, now time.Time) Explanation {
	tr := b.Engine.Trace(route)
	var caches []rtr.CacheInfo
	if b.Caches != nil {
		caches = b.Caches.Caches()
	}
	x := &builder{b: b, route: route, tr: tr, now: now.UTC(), caches: caches}
	e := Explanation{Route: routeRef(route, routerName), Settings: x.settings()}
	e.Checks = []Check{x.rovCheck(), x.aspaCheck()}
	e.Posture = posture(tr.Posture)
	e.Hints = x.hints
	e.Stored = stored(route, tr)
	return e
}

// builder is the state of one Explain.
type builder struct {
	b      *Builder
	route  *types.Route
	tr     validation.Trace
	now    time.Time
	caches []rtr.CacheInfo
	hints  []Hint
	// records memoizes the ASPA store lookups by customer AS.
	records map[uint32]aspaRecord
}

type aspaRecord struct {
	providers []uint32 // the union, sorted; nil without a record
	owners    []store.Owner
}

func routeRef(r *types.Route, routerName string) RouteRef {
	ref := RouteRef{
		Prefix:            r.Prefix.String(),
		Router:            r.Router.String(),
		RouterName:        routerName,
		PeerDistinguisher: types.FormatRD(r.PeerDistinguisher),
		PeerType:          types.PeerTypeName(r.PeerType),
		PeerAddr:          r.PeerAddr.String(),
		PeerASN:           r.PeerASN,
		PathID:            r.PathID,
		RIB:               r.RIBType.String(),
		OriginASN:         r.OriginASN(),
		ASPath:            r.ASPath,
		NextHop:           r.NextHop.String(),
	}
	if !r.Timestamp.IsZero() {
		ref.Timestamp = r.Timestamp.UTC().Format(time.RFC3339)
	}
	return ref
}

// ─── provenance ───

// provenance collects what each cache supplied to one check.
type provenance struct {
	x        *builder
	supplied map[string][]string // cache ID -> items, in order, no repeats
	unattr   []string
}

func (x *builder) newProvenance() *provenance {
	return &provenance{x: x, supplied: map[string][]string{}}
}

func addOnce(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}

// owners attributes item to the caches whose owner is listed; an owner no
// registered cache has (Unowned: a snapshot restore, demo VRPs) makes it
// unattributed.
func (p *provenance) owners(owners []store.Owner, item string) {
	for _, o := range owners {
		found := false
		for _, c := range p.x.caches {
			if c.Owner == o && o != store.Unowned {
				p.supplied[c.ID] = addOnce(p.supplied[c.ID], item)
				found = true
			}
		}
		if !found {
			p.unattr = addOnce(p.unattr, item)
		}
	}
}

// mask is owners for an owner mask from the published VRP index.
func (p *provenance) mask(m uint64, item string) {
	var owners []store.Owner
	for o := 0; o < store.MaxOwners; o++ {
		if m&(uint64(1)<<o) != 0 {
			owners = append(owners, store.Owner(o))
		}
	}
	p.owners(owners, item)
}

// all attributes item to every cache keep accepts.
func (p *provenance) all(item string, keep func(rtr.CacheInfo) bool) {
	for _, c := range p.x.caches {
		if keep == nil || keep(c) {
			p.supplied[c.ID] = addOnce(p.supplied[c.ID], item)
		}
	}
}

func (p *provenance) build() *Provenance {
	out := &Provenance{Attribution: attributionPerCache, Caches: []CacheData{}, Unattributed: p.unattr}
	for _, c := range p.x.caches { // registry order
		items, ok := p.supplied[c.ID]
		if !ok {
			continue
		}
		d := CacheData{CacheID: c.ID, Serial: c.Serial, ProtocolVersion: c.ProtocolVersion, Supplied: items}
		if !c.LastSerialChange.IsZero() {
			t := c.LastSerialChange.UTC()
			age := p.x.now.Sub(t).Nanoseconds()
			d.LastSerialChangeAt, d.DataAgeNs = &t, &age
		}
		out.Caches = append(out.Caches, d)
	}
	return out
}

// ─── rov ───

var originSourceNames = map[types.OriginSource]string{
	types.OriginFromPath:      "as_path",
	types.OriginNone:          "none_as_set",
	types.OriginLocalAS:       "local_as",
	types.OriginLocalConfedID: "local_confed_id",
	types.OriginConfedID:      "confed_id",
	types.OriginConfedMember:  "confed_member",
	types.OriginSubstituted:   "substituted",
}

func rovVerdict(s types.ROVState) Verdict {
	switch s {
	case types.ROVValid:
		return VerdictPass
	case types.ROVInvalid:
		return VerdictFail
	case types.ROVNotFound:
		return VerdictInconclusive
	}
	return VerdictNotEvaluated
}

func (x *builder) rovCheck() Check {
	res := x.tr.ROV
	c := Check{Kind: KindROV, Name: KindROV, Source: sourceRPKI, State: res.State.String(),
		Verdict: rovVerdict(res.State), ReasonCode: res.Code.String(), Reason: res.Reason}
	if !x.tr.ROVRun {
		c.ReasonCode = "disabled"
		return c
	}
	origin, src := x.route.OriginAS()
	raw := origin
	if res.ValidatedOrigin != 0 {
		// A private origin validated as the AS it is announced as once
		// private ASes are removed: VRPs are matched against that.
		origin, src = res.ValidatedOrigin, types.OriginSubstituted
	}
	bits := x.route.Prefix.Bits()
	known := src != types.OriginNone && origin != 0
	d := &ROVDetail{OriginASN: raw, OriginSource: originSourceNames[src], PrefixLength: bits,
		CoveringCount: len(x.tr.Covering), Covering: []VRPOutcome{}}
	if src == types.OriginSubstituted {
		d.ValidatedOriginASN = origin
	}
	ex := x.tr.ROVExplanation
	p := x.newProvenance()
	decidingSeen := false
	for i, v := range x.tr.Covering {
		o := VRPOutcome{Prefix: v.Prefix.String(), ASN: v.ASN, MaxLength: v.MaxLength, Caches: []string{}}
		switch {
		case !known || v.ASN != origin:
			o.Match = "as_mismatch"
		case bits <= int(v.MaxLength):
			o.Match = "matched"
		default:
			o.Match = "max_length_exceeded"
		}
		var m uint64
		if i < len(x.tr.CoveringOwners) {
			m = x.tr.CoveringOwners[i]
		}
		o.Caches = x.cacheIDsForMask(m)
		if ex.HasDeciding && !decidingSeen && v == ex.Deciding {
			decidingSeen, o.Deciding = true, true
			dv := o
			d.Deciding = &dv
			p.mask(m, suppliedDecidingVRP)
		}
		if len(d.Covering) < maxCoveringListed {
			d.Covering = append(d.Covering, o)
		}
	}
	if !ex.HasDeciding {
		// No VRP decided (not_found): every cache's data agreed by not
		// covering the prefix.
		p.all(suppliedAbsence, nil)
	}
	c.ROV, c.Provenance = d, p.build()
	return c
}

func (x *builder) cacheIDsForMask(m uint64) []string {
	ids := []string{}
	for _, c := range x.caches {
		if c.Owner != store.Unowned && m&(uint64(1)<<c.Owner) != 0 {
			ids = append(ids, c.ID)
		}
	}
	return ids
}

// ─── aspa ───

func aspaVerdict(s types.ASPAState) Verdict {
	switch s {
	case types.ASPAValid:
		return VerdictPass
	case types.ASPAInvalid:
		return VerdictFail
	case types.ASPAUnknown, types.ASPAUnverifiable:
		return VerdictInconclusive
	}
	return VerdictNotEvaluated
}

func hopAuthName(a types.HopAuth) string {
	switch a {
	case types.HopAuthorized:
		return "Authorized"
	case types.HopNotAuthorized:
		return "NotAuthorized"
	case types.HopNoASPA:
		return "NoASPA"
	}
	return "Skipped"
}

// record returns customer's ASPA record, memoized.
func (x *builder) record(customer uint32) aspaRecord {
	if r, ok := x.records[customer]; ok {
		return r
	}
	if x.records == nil {
		x.records = map[uint32]aspaRecord{}
	}
	var r aspaRecord
	if x.b.ASPA != nil {
		if rec := x.b.ASPA.GetRecord(customer); rec != nil {
			for p := range rec.Providers {
				r.providers = append(r.providers, p)
			}
			slices.Sort(r.providers)
			if r.providers == nil {
				r.providers = []uint32{}
			}
		}
		for o := range x.b.ASPA.OwnerProviders(customer) {
			r.owners = append(r.owners, o)
		}
		slices.Sort(r.owners)
	}
	x.records[customer] = r
	return r
}

func (x *builder) aspaCheck() Check {
	res, at := x.tr.ASPA, x.tr.ASPATrace
	c := Check{Kind: KindASPA, Name: KindASPA, Source: sourceRPKI, State: res.State.String(),
		Verdict: aspaVerdict(res.State), Reason: res.Reason}
	d := &ASPADetail{ReceivedPath: nonNil(x.route.ASPath), VerifiedPath: []uint32{}, Hops: []Hop{}} // verified: none unless ASPA ran
	c.ASPA = d
	if res.LeadingLocalASStripped {
		d.PathNotes = append(d.PathNotes, fmt.Sprintf(pathNoteLeadingLocalASFormat, x.route.LocalASN))
	}
	if !x.tr.ASPARun {
		switch {
		case res.State == types.ASPANotEvaluated:
			c.ReasonCode = "disabled"
		case x.route.RIBType.IsAdjRIBOut():
			c.ReasonCode = "adj_rib_out"
		case res.Reason == validation.ASPAReasonNoData:
			c.ReasonCode = "no_aspa_data"
			// Which caches have no RTR v2 session (gap 12).
			p := x.newProvenance()
			p.all(suppliedNoASPASession, func(ci rtr.CacheInfo) bool { return ci.ProtocolVersion < 2 })
			c.Provenance = p.build()
		default:
			c.ReasonCode = "not_run"
		}
		d.NeighborCheck.Reason = "not applied: ASPA did not run"
		return c
	}

	v := x.tr.Verified
	d.VerifiedPath = nonNil(v.ASPath)
	d.Procedure = res.Procedure.String()
	d.ProcedureSource = x.procedureSource(res, at.Selection, v)
	d.NeighborCheck = x.neighborCheck(res, at)
	if at.Walked && at.N < len(v.ASPath) {
		d.PathNotes = append(d.PathNotes, fmt.Sprintf("prepends collapsed: %d ASes to %d", len(v.ASPath), at.N))
	}
	if x.route.RIBType != types.LocRIB && x.route.LocalASN != 0 && x.route.OriginASN() == x.route.LocalASN && len(v.ASPath) > 0 {
		d.PathNotes = append(d.PathNotes, fmt.Sprintf("origin AS%d is this router's own AS: its own prefix, learned back", x.route.LocalASN))
	}
	d.N = at.N

	p := x.newProvenance()
	gapHops := map[uint32]int{}
	var gapOrder []uint32
	allAuthorized := true
	for i, h := range res.HopDetails {
		hop := Hop{CustomerASN: h.CustomerASN, ProviderASN: h.ProviderASN, Authorization: hopAuthName(h.Authorization), Ramp: "up"}
		if i >= at.UpHops {
			hop.Ramp = "down"
		}
		if h.Authorization != types.HopAuthorized {
			allAuthorized = false
		}
		item := fmt.Sprintf("aspa:AS%d", h.CustomerASN)
		switch h.Authorization {
		case types.HopNoASPA:
			if gapHops[h.CustomerASN] == 0 {
				gapOrder = append(gapOrder, h.CustomerASN)
			}
			gapHops[h.CustomerASN]++
			p.all(fmt.Sprintf("%s:AS%d", suppliedAbsence, h.CustomerASN), func(ci rtr.CacheInfo) bool { return ci.ProtocolVersion >= 2 })
		default:
			rec := x.record(h.CustomerASN)
			if h.Authorization == types.HopNotAuthorized {
				hop.Providers = rec.providers
			}
			hop.Caches = x.cacheIDs(rec.owners)
			p.owners(rec.owners, item)
		}
		d.Hops = append(d.Hops, hop)
	}
	for _, asn := range gapOrder {
		d.Gaps = append(d.Gaps, Gap{CustomerASN: asn, Hops: gapHops[asn]})
	}
	if at.Walked {
		d.Ramps = ramps(res.State, at)
	}
	if fh := res.FailingHop; fh != nil {
		for i := range d.Hops {
			if d.Hops[i].CustomerASN == fh.CustomerASN && d.Hops[i].ProviderASN == fh.ProviderASN && d.Hops[i].Ramp == "up" {
				h := d.Hops[i]
				d.FailingHop = &h
				break
			}
		}
	}
	c.ReasonCode, c.Reason = aspaReason(res, at, d, allAuthorized, gapOrder)
	c.Provenance = p.build()
	if res.ProcedureSource == types.ASPASourceDefault {
		x.hints = append(x.hints, x.defaultProcedureHint(res, v))
	}
	return c
}

func nonNil(p []uint32) []uint32 {
	if p == nil {
		return []uint32{}
	}
	return p
}

func (x *builder) cacheIDs(owners []store.Owner) []string {
	var ids []string
	for _, o := range owners {
		for _, c := range x.caches {
			if c.Owner == o && o != store.Unowned {
				ids = append(ids, c.ID)
			}
		}
	}
	return ids
}

// target names what an aspa-peers entry would be keyed on for the route:
// the peer address, or for Loc-RIB the path's first AS.
func (x *builder) target(v *types.Route) string {
	if x.route.RIBType == types.LocRIB {
		if len(v.ASPath) > 0 {
			return fmt.Sprintf("AS%d (the path's first AS)", v.ASPath[0])
		}
		return "the path's first AS"
	}
	return x.route.PeerAddr.String()
}

func (x *builder) procedureSource(res types.ASPAResult, sel aspa.Selection, v *types.Route) ProcedureSource {
	ps := ProcedureSource{Kind: res.ProcedureSource.String()}
	switch res.ProcedureSource {
	case types.ASPASourceConfigAddress:
		ps.Detail = fmt.Sprintf("validation.aspa-peers entry for address %s, neighbor-role %s", x.route.PeerAddr, sel.Role)
	case types.ASPASourceConfigASN:
		asn := x.route.PeerASN
		if x.route.RIBType == types.LocRIB && len(v.ASPath) > 0 {
			asn = v.ASPath[0]
		}
		ps.Detail = fmt.Sprintf("validation.aspa-peers entry for AS%d, neighbor-role %s", asn, sel.Role)
	case types.ASPASourcePeerGroup:
		ps.Detail = fmt.Sprintf("peer group %s, neighbor-role %s; no aspa-peers entry for %s", sel.Group, sel.Role, x.target(v))
	case types.ASPASourceBGPRole:
		ps.Detail = fmt.Sprintf("the session's BGP Roles, neighbor-role %s; no aspa-peers entry or peer-group neighbor-role for %s", sel.Role, x.target(v))
	default:
		var setting string
		switch x.tr.ASPADefault {
		case "auto":
			setting = fmt.Sprintf("validation.aspa-default-procedure: auto (%s: upstream)", x.noBGPRole())
		case "":
			setting = "validation.aspa-default-procedure not set (upstream)"
		default:
			setting = "validation.aspa-default-procedure: " + x.tr.ASPADefault
		}
		if x.route.RIBType == types.LocRIB {
			ps.Detail = fmt.Sprintf("%s; no aspa-peers asn entry for %s", setting, x.target(v))
		} else {
			ps.Detail = fmt.Sprintf("%s; no aspa-peers entry for %s or AS%d", setting, x.route.PeerAddr, x.route.PeerASN)
		}
	}
	return ps
}

// noBGPRole says why aspa-default-procedure auto found no BGP Role for the
// route.
func (x *builder) noBGPRole() string {
	switch r := x.route; {
	case r.RIBType == types.LocRIB:
		return "a Loc-RIB route has no session to take a BGP Role from"
	case r.LocalASN != 0 && r.PeerASN == r.LocalASN:
		return "an iBGP session has no BGP Role"
	}
	return "no BGP Role known for the session"
}

// settings says where the route's validation settings came from (see
// Settings).
func (x *builder) settings() Settings {
	p := x.tr.Profile
	s := Settings{
		PeerGroups: p.Groups,
		ROV:        switchSetting(x.tr.ROVOn, p.ROV.Set, p.ROV.Group, "validation.rov"),
		ASPA:       switchSetting(x.tr.ASPAOn, p.ASPA.Set, p.ASPA.Group, "validation.aspa"),
	}
	s.PrivateOriginAS = Setting{From: "not set"}
	if a := p.PrivateOriginAS; a.AS != 0 {
		s.PrivateOriginAS = Setting{Value: fmt.Sprint(a.AS), From: "peer group " + a.Group}
	}
	s.PrivateOriginMode = Setting{Value: config.PrivateOriginNearestPublic, From: "default"}
	if m := p.PrivateOriginMode; m.Mode != "" {
		s.PrivateOriginMode = Setting{Value: m.Mode, From: "peer group " + m.Group}
	}
	sel := x.tr.Selection
	s.NeighborRole.Value = sel.Role
	switch {
	case x.route.RIBType.IsAdjRIBOut():
		s.NeighborRole.From = "not applicable: Adj-RIB-Out"
	case sel.Source == types.ASPASourceConfigAddress:
		s.NeighborRole.From = "validation.aspa-peers address " + x.route.PeerAddr.Unmap().String()
	case sel.Source == types.ASPASourceConfigASN:
		asn := x.route.PeerASN
		if x.route.RIBType == types.LocRIB {
			if v, _ := validation.VerificationPath(x.route); len(v.ASPath) > 0 {
				asn = v.ASPath[0]
			}
		}
		s.NeighborRole.From = fmt.Sprintf("validation.aspa-peers asn %d", asn)
	case sel.Source == types.ASPASourcePeerGroup:
		s.NeighborRole.From = "peer group " + sel.Group
	case sel.Source == types.ASPASourceBGPRole:
		s.NeighborRole.From = "the session's BGP Roles"
	case x.groupRoleSkippedForIBGP():
		s.NeighborRole.From = fmt.Sprintf("validation.aspa-default-procedure: peer group %s's neighbor-role %s does not apply to an iBGP peer",
			x.tr.Profile.NeighborRole.Group, x.tr.Profile.NeighborRole.Role)
	default:
		s.NeighborRole.From = "validation.aspa-default-procedure"
	}
	return s
}

// groupRoleSkippedForIBGP reports whether a peer group set a neighbor-role
// that validation ignored because the peer is iBGP (see Engine.selection).
func (x *builder) groupRoleSkippedForIBGP() bool {
	r := x.route
	return r.RIBType != types.LocRIB && !r.RIBType.IsAdjRIBOut() && r.LocalASN != 0 && r.PeerASN == r.LocalASN &&
		x.tr.Profile.NeighborRole.Role != "" && x.tr.Selection.Source == types.ASPASourceDefault
}

// switchSetting is an on/off setting: from the peer group that set it, or
// from global.
func switchSetting(on, set bool, group, global string) Setting {
	s := Setting{Value: "off", From: global}
	if on {
		s.Value = "on"
	}
	if set {
		s.From = "peer group " + group
	}
	return s
}

// defaultProcedureHint is the hint for a route verified with the default
// procedure: on a provider session it is the wrong one (R4).
func (x *builder) defaultProcedureHint(res types.ASPAResult, v *types.Route) Hint {
	text := fmt.Sprintf("no aspa-peers entry for %s; if it is a provider, set neighbor-role: provider", x.target(v))
	if res.Procedure == types.ASPADownstream {
		text = fmt.Sprintf("no aspa-peers entry for %s; if it is a customer or a peer, set its neighbor-role", x.target(v))
	}
	return Hint{Code: hintCodeDefaultProcedure, Text: text}
}

func (x *builder) neighborCheck(res types.ASPAResult, at aspa.Trace) NeighborCheck {
	switch {
	case at.NeighborCheckFailed:
		return NeighborCheck{Applied: true, Reason: res.Reason}
	case at.NeighborCheckApplied:
		return NeighborCheck{Applied: true, Passed: true,
			Reason: fmt.Sprintf("the first AS of the verified path is AS%d, the peer's", x.route.PeerASN)}
	case x.route.RIBType == types.LocRIB:
		return NeighborCheck{Reason: "not applied to Loc-RIB routes: the neighbor AS is the path's first AS"}
	case at.Selection.Role == "rs":
		return NeighborCheck{Reason: "not applied: route-server peer (neighbor-role rs)"}
	case x.groupRoleSkippedForIBGP():
		return NeighborCheck{Reason: fmt.Sprintf("not applied: iBGP peer; peer group %s's neighbor-role does not apply to iBGP", x.tr.Profile.NeighborRole.Group)}
	case res.ProcedureSource == types.ASPASourcePeerGroup && x.route.LocalASN == 0:
		return NeighborCheck{Reason: "not applied: the router's own AS is not known yet, so an iBGP peer cannot be told apart; a peer group's neighbor-role enables the check once it is"}
	case res.ProcedureSource == types.ASPASourceBGPRole && x.route.LocalASN == 0:
		return NeighborCheck{Reason: "not applied: the router's own AS is not known yet, so an iBGP peer cannot be told apart; the session's BGP Roles enable the check once it is"}
	case res.ProcedureSource == types.ASPASourceDefault:
		return NeighborCheck{Reason: "not applied: the neighbor's role is not known; a neighbor-role other than rs enables it"}
	}
	return NeighborCheck{Reason: "not applied: empty AS_PATH or unknown peer AS"}
}

func ramps(state types.ASPAState, at aspa.Trace) *Ramps {
	r := &Ramps{MaxUp: at.MaxUp, MinUp: at.MinUp}
	n := at.N
	if !at.Downstream {
		switch state {
		case types.ASPAInvalid:
			r.Test = fmt.Sprintf("max_up_ramp %d < N %d -> Invalid", at.MaxUp, n)
		case types.ASPAUnknown:
			r.Test = fmt.Sprintf("max_up_ramp %d = N; min_up_ramp %d < N %d -> Unknown", at.MaxUp, at.MinUp, n)
		default:
			if n == 1 {
				r.Test = "N 1: Valid without lookups"
			} else {
				r.Test = fmt.Sprintf("max_up_ramp %d = min_up_ramp %d = N %d -> Valid", at.MaxUp, at.MinUp, n)
			}
		}
		return r
	}
	maxDown, minDown := at.MaxDown, at.MinDown
	r.MaxDown, r.MinDown = &maxDown, &minDown
	switch state {
	case types.ASPAInvalid:
		r.Test = fmt.Sprintf("max_up_ramp %d + max_down_ramp %d < N %d -> Invalid", at.MaxUp, maxDown, n)
	case types.ASPAUnknown:
		r.Test = fmt.Sprintf("min_up_ramp %d + min_down_ramp %d < N %d -> Unknown", at.MinUp, minDown, n)
	default:
		r.Test = fmt.Sprintf("min_up_ramp %d + min_down_ramp %d >= N %d -> Valid", at.MinUp, minDown, n)
	}
	return r
}

func aspaReason(res types.ASPAResult, at aspa.Trace, d *ASPADetail, allAuthorized bool, gaps []uint32) (string, string) {
	switch res.State {
	case types.ASPAInvalid:
		if at.NeighborCheckFailed {
			return "neighbor_as_check_failed", res.Reason
		}
		if h := d.FailingHop; h != nil {
			return "hop_not_authorized", fmt.Sprintf("hop AS%d -> AS%d: AS%d is not among AS%d's providers",
				h.CustomerASN, h.ProviderASN, h.ProviderASN, h.CustomerASN)
		}
		return "invalid", d.Ramps.Test
	case types.ASPAUnverifiable:
		if at.Confed {
			return "confederation", res.Reason
		}
		return "as_set", res.Reason
	case types.ASPAUnknown:
		if !at.Walked {
			return "empty_path", res.Reason
		}
		names := make([]string, len(gaps))
		for i, a := range gaps {
			names[i] = fmt.Sprintf("AS%d", a)
		}
		if len(gaps) == 1 {
			for _, h := range d.Hops {
				if h.CustomerASN == gaps[0] && h.Authorization == "NoASPA" {
					return "hop_no_aspa", fmt.Sprintf("no ASPA for AS%d: hop AS%d -> AS%d cannot be verified",
						gaps[0], h.CustomerASN, h.ProviderASN)
				}
			}
		}
		return "hop_no_aspa", fmt.Sprintf("no ASPA for %s: their hops cannot be verified", strings.Join(names, ", "))
	case types.ASPAValid:
		switch {
		case at.N == 1:
			return "single_as_path", "single-AS path: no customer-provider hop to verify (N=1)"
		case allAuthorized:
			return "all_hops_authorized", "every hop authorized"
		}
		return "ramps_cover_path", fmt.Sprintf("valid under the %s procedure: %s", res.Procedure, d.Ramps.Test)
	}
	return "unknown", res.Reason
}

// ─── posture and stored ───

func posture(d types.PostureDerivation) PostureDerivation {
	p := PostureDerivation{
		Posture: string(d.Posture),
		Inputs:  map[string]string{KindROV: d.ROV.String(), KindASPA: d.ASPA.String()},
		Row:     d.Row,
	}
	if d.ROVSubstituted {
		p.Substitutions = append(p.Substitutions, Substitution{Check: KindROV, State: stateNotEvaluated, CountedAs: d.ROV.String()})
	}
	if d.ASPASubstituted {
		p.Substitutions = append(p.Substitutions, Substitution{Check: KindASPA, State: stateNotEvaluated, CountedAs: d.ASPA.String()})
	}
	switch d.Row {
	case 1:
		p.Rule = fmt.Sprintf("row 1: ROV Invalid x any ASPA -> %s", d.Posture)
	case 8:
		p.Rule = fmt.Sprintf("row 8: ROV NotEvaluated x ASPA %s (not Invalid) -> %s", d.ASPA, d.Posture)
	default:
		p.Rule = fmt.Sprintf("row %d: ROV %s x ASPA %s -> %s", d.Row, d.ROV, d.ASPA, d.Posture)
	}
	return p
}

// stored is the route's stored annotation when it differs from the trace.
func stored(r *types.Route, tr validation.Trace) *StoredAnnotation {
	same := r.ROV.State == tr.ROV.State && r.ROV.Code == tr.ROV.Code &&
		r.ASPA.State == tr.ASPA.State && r.SecurityPosture == tr.Posture.Posture &&
		hopEqual(r.ASPA.FailingHop, tr.ASPA.FailingHop)
	if same {
		return nil
	}
	s := &StoredAnnotation{ROV: r.ROV.State.String(), ASPA: r.ASPA.State.String(), Posture: string(types.PostureOf(r))}
	if h := r.ASPA.FailingHop; h != nil {
		s.FailingHop = &Hop{CustomerASN: h.CustomerASN, ProviderASN: h.ProviderASN}
	}
	return s
}

func hopEqual(a, b *types.ASPAHop) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.CustomerASN == b.CustomerASN && a.ProviderASN == b.ProviderASN
}
