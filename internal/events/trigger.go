package events

import (
	"net/netip"
	"slices"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Trigger evaluates an Event and reports whether the associated rule should fire.
type Trigger interface {
	Matches(event Event) bool
}

// applicable is a Trigger that asks about some kinds of event only: a
// route condition about route events, a scope condition about events with
// a router and peer. appliesTo reports whether event is one of them.
// A not trigger matches only events its sub-trigger applies to, so that
// "not prefix 10.0.0.0/8" matches routes outside 10.0.0.0/8, not every
// peer_down or RTR cache event. A Trigger without the method applies to
// every event.
type applicable interface {
	appliesTo(event Event) bool
}

// applies reports whether t asks about event (see applicable).
func applies(t Trigger, event Event) bool {
	if a, ok := t.(applicable); ok {
		return a.appliesTo(event)
	}
	return true
}

// routeCondition is embedded by the triggers that are about one route:
// posture, posture_change, prefix, rib, asn and protected_asn. They apply
// to events with a route, and never to a peer_down event, which is about a
// peer instance and has no route. That is checked on the event's type,
// not left to a nil Route.
type routeCondition struct{}

func (routeCondition) appliesTo(event Event) bool { return aboutRoute(event) }

// aboutRoute reports whether event is about one route: it has a route and
// is not a peer_down event.
func aboutRoute(event Event) bool {
	return event.Type != EventTypePeerDown && event.Route != nil
}

// PostureTrigger fires when NewPosture matches any of the configured postures.
// It evaluates current steady state, not transitions.
type PostureTrigger struct {
	routeCondition
	Postures []types.SecurityPosture
}

// Matches returns true if event.NewPosture is in the configured posture list.
// Never for a peer_down event.
func (t *PostureTrigger) Matches(event Event) bool {
	return event.Type != EventTypePeerDown && slices.Contains(t.Postures, event.NewPosture)
}

// PostureChangeTrigger fires when OldPosture != NewPosture and NewPosture
// matches any of the configured postures. It catches transitions, not steady state.
type PostureChangeTrigger struct {
	routeCondition
	Postures []types.SecurityPosture
}

// Matches returns true when the event represents a posture transition to one of the
// configured postures. Never for a peer_down event.
func (t *PostureChangeTrigger) Matches(event Event) bool {
	return event.Type != EventTypePeerDown && event.OldPosture != event.NewPosture &&
		slices.Contains(t.Postures, event.NewPosture)
}

// PrefixTrigger fires when the event's route prefix is one of the configured
// prefixes or, unless Exact, more specific than one of them.
type PrefixTrigger struct {
	routeCondition
	// Supernet, if valid, is a covering prefix; any contained or identical
	// prefix matches (only the identical one if Exact). Prefixes are more
	// of them: the trigger matches if any one does. BuildEngine fills
	// Prefixes from both prefix and prefixes; Supernet is kept for callers
	// that build a PrefixTrigger themselves.
	Supernet netip.Prefix
	Prefixes []netip.Prefix
	// Exact (match: exact) matches only the configured prefixes themselves:
	// 0.0.0.0/0 then matches the IPv4 default route and nothing else.
	// Otherwise (match: longer, the default) a prefix matches every route
	// it covers: 0.0.0.0/0 matches every IPv4 route.
	Exact bool
}

// Matches returns true if the event's route prefix matches one of the
// configured prefixes. Never for a peer_down event.
func (t *PrefixTrigger) Matches(event Event) bool {
	if !aboutRoute(event) {
		return false
	}
	p := event.Route.Prefix.Masked()
	if t.Supernet.IsValid() && prefixMatches(t.Supernet, p, t.Exact) {
		return true
	}
	for _, q := range t.Prefixes {
		if prefixMatches(q, p, t.Exact) {
			return true
		}
	}
	return false
}

// prefixMatches reports whether route prefix p is q (exact) or q or more
// specific (longer). An IPv4 q never matches an IPv6 p, nor the reverse.
func prefixMatches(q, p netip.Prefix, exact bool) bool {
	if exact {
		return q.Masked() == p
	}
	return q.Bits() <= p.Bits() && q.Contains(p.Addr())
}

// RIBTrigger fires when the event's route is in one of the configured RIBs.
// A router that sends several RIBs fires a rule once per RIB; in a compound
// trigger it keeps the rule to some of them.
type RIBTrigger struct {
	routeCondition
	RIBs types.RIBSet
}

// Matches returns true if the event's route is in one of the RIBs. Never
// for a peer_down event.
func (t *RIBTrigger) Matches(event Event) bool {
	return aboutRoute(event) && t.RIBs.Has(event.Route.RIBType)
}

// ASNTrigger fires when the event's route involves one of the configured ASNs.
// Match controls the scope: "origin" (default) checks only route.OriginASN();
// "path" checks every ASN in the full AS path.
type ASNTrigger struct {
	routeCondition
	ASNs  []uint32
	Match string
}

// Matches returns true when the route involves one of the configured ASNs.
// Never for a peer_down event.
func (t *ASNTrigger) Matches(event Event) bool {
	if !aboutRoute(event) {
		return false
	}
	if t.Match == "path" {
		for _, asn := range event.Route.ASPath {
			if slices.Contains(t.ASNs, asn) {
				return true
			}
		}
		return false
	}
	// default: "origin"
	return slices.Contains(t.ASNs, event.Route.OriginASN())
}

// ProtectedASNTrigger fires when a route's origin violates a VRP that names one
// of the configured ASNs as the authorized originator. This detects prefix
// hijacks: the hijacking route does not contain the protected ASN in its path,
// but the covering VRP names it as the only authorized origin.
//
// It relies on ROV.MatchedVRPs populated by the validation engine before the
// event is emitted — no VRP store access is needed at match time.
type ProtectedASNTrigger struct {
	routeCondition
	ASNs []uint32
}

// Matches returns true when the route is origin-invalid and a covering VRP
// authorises one of the protected ASNs for the route's prefix. Never for a
// peer_down event.
func (t *ProtectedASNTrigger) Matches(event Event) bool {
	if !aboutRoute(event) {
		return false
	}
	if event.NewPosture != types.PostureOriginInvalid {
		return false
	}
	for _, vrp := range event.Route.ROV.MatchedVRPs {
		if slices.Contains(t.ASNs, vrp.ASN) {
			return true
		}
	}
	return false
}

// CacheUnhealthyTrigger fires on EventTypeCacheUnhealthy events.
type CacheUnhealthyTrigger struct{}

// Matches returns true for any cache-unhealthy event.
func (t *CacheUnhealthyTrigger) Matches(event Event) bool {
	return event.Type == EventTypeCacheUnhealthy
}

// SourceTrigger fires on events whose Source is one of the configured
// sources (SourceBMP, SourceRTR). Combined with other triggers in a compound
// one, it keeps a rule to BMP-driven or RTR-driven changes.
type SourceTrigger struct {
	Sources []string
}

// Matches returns true if event.Source is in the configured list. Never for
// a peer_down event, though its source is bmp: the source trigger predates
// peer_down, and a rule written with it must not start firing on one. A
// rule selects peer_down with the event trigger.
func (t *SourceTrigger) Matches(event Event) bool {
	return event.Type != EventTypePeerDown && slices.Contains(t.Sources, event.Source)
}

// RTRBulkChangeTrigger fires on rtr_bulk_change events. Such an event already
// reaches every rule a suppressed per-route event would have fired; this
// trigger is for a rule that wants every bulk change whatever it changed.
type RTRBulkChangeTrigger struct{}

// Matches returns true for any rtr_bulk_change event.
func (t *RTRBulkChangeTrigger) Matches(event Event) bool {
	return event.Type == EventTypeRTRBulkChange
}

// RTRStaleTrigger fires on rtr_stale events: an RTR cache whose data has
// stopped changing.
type RTRStaleTrigger struct{}

// Matches returns true for any rtr_stale event.
func (t *RTRStaleTrigger) Matches(event Event) bool { return event.Type == EventTypeRTRStale }

// RTRDataRegressedTrigger fires on rtr_data_regressed events: an RTR cache
// that returned to earlier data.
type RTRDataRegressedTrigger struct{}

// Matches returns true for any rtr_data_regressed event.
func (t *RTRDataRegressedTrigger) Matches(event Event) bool {
	return event.Type == EventTypeRTRDataRegressed
}

// RTRUpdateImpactTrigger fires on rtr_update_impact events that reach any of
// its thresholds (a threshold of 0 is off): routes whose coverage was lost
// (impact.Classes), routes newly invalid, routes changed at all, and masked
// changes. FullSyncs false skips full syncs. The defaults
// (DefaultImpactTrigger) are provisional: validated only on an 18-route lab,
// to be tuned on a full-table deployment.
type RTRUpdateImpactTrigger struct {
	MinCoverageLost  int
	MinNewlyInvalid  int
	MinRoutesChanged int
	MinMasked        int
	FullSyncs        bool
}

// DefaultImpactTrigger is the rtr_update_impact trigger with no threshold
// set: 10 routes losing coverage, or 10 newly invalid; full syncs included.
// Provisional (see RTRUpdateImpactTrigger).
var DefaultImpactTrigger = RTRUpdateImpactTrigger{MinCoverageLost: 10, MinNewlyInvalid: 10, FullSyncs: true}

// Matches returns true for an rtr_update_impact event that reaches a
// threshold.
func (t *RTRUpdateImpactTrigger) Matches(event Event) bool {
	r := event.Impact
	if event.Type != EventTypeRTRUpdateImpact || r == nil {
		return false
	}
	if !t.FullSyncs && r.FullSyncReason != nil {
		return false
	}
	im := r.Impact
	masked := r.Masked.VRPWithdrawnStillHeld + r.Masked.VRPAnnouncedAlreadyHeld + r.Masked.ASPAMasked
	return reached(t.MinCoverageLost, im.Classes.CoverageLost) || reached(t.MinNewlyInvalid, im.Classes.NewlyInvalid) ||
		reached(t.MinRoutesChanged, im.RoutesChanged) || reached(t.MinMasked, masked)
}

func reached(threshold, n int) bool { return threshold > 0 && n >= threshold }

// hasBulkTrigger reports whether t is, or contains, an rtr_bulk_change
// trigger: whether its rule asked for bulk changes.
func hasBulkTrigger(t Trigger) bool {
	switch t := t.(type) {
	case *RTRBulkChangeTrigger:
		return true
	case *CompoundTrigger:
		for _, sub := range t.Triggers {
			if hasBulkTrigger(sub) {
				return true
			}
		}
	}
	return false
}

// CompoundTrigger combines sub-triggers with AND, OR or NOT logic.
type CompoundTrigger struct {
	// Op is "and" (all must match), "or" (any must match) or "not" (the
	// one sub-trigger must not match). Defaults to "and".
	Op       string
	Triggers []Trigger
}

// Matches evaluates sub-triggers according to the configured operator.
//
// not matches an event its sub-trigger applies to but does not match (see
// applicable): "not prefix 0.0.0.0/0 exact" matches every route event but
// the IPv4 default route's, and no peer_down or RTR cache event.
func (t *CompoundTrigger) Matches(event Event) bool {
	if t.Op == "not" {
		return len(t.Triggers) == 1 && applies(t.Triggers[0], event) && !t.Triggers[0].Matches(event)
	}
	if t.Op == "or" {
		for _, sub := range t.Triggers {
			if sub.Matches(event) {
				return true
			}
		}
		return false
	}
	// default: "and"
	for _, sub := range t.Triggers {
		if !sub.Matches(event) {
			return false
		}
	}
	return true
}

// appliesTo: a compound trigger applies to the events every one of its
// sub-triggers applies to, so that a not around it never matches an event
// one of them cannot speak to.
func (t *CompoundTrigger) appliesTo(event Event) bool {
	for _, sub := range t.Triggers {
		if !applies(sub, event) {
			return false
		}
	}
	return true
}

// Event kinds as the event trigger names them.
var eventNames = map[string]EventType{
	"announce":  EventTypeNewRoute,      // a route seen for the first time
	"update":    EventTypePostureChange, // a known route's attributes or posture changed
	"withdraw":  EventTypeRouteWithdraw, // one route withdrawn
	"peer_down": EventTypePeerDown,      // a peer instance's routes withdrawn at once
}

// EventTrigger fires on events of the configured types: new_route
// (announce), posture_change (update), route_withdraw (withdraw) and
// peer_down.
type EventTrigger struct {
	Types []EventType
}

// Matches returns true if the event's type is one of the configured ones.
func (t *EventTrigger) Matches(event Event) bool {
	return slices.Contains(t.Types, event.Type)
}

// appliesTo: the event trigger speaks to the four kinds it can name.
func (t *EventTrigger) appliesTo(event Event) bool {
	for _, typ := range eventNames {
		if event.Type == typ {
			return true
		}
	}
	return false
}

// ScopeTrigger is the vrf, peer_group, router and peer triggers: each a
// one-dimension scope.Scope, matched with Scope.Matches on the event's
// peer instance (subjectOf). It matches route events and peer_down events
// only; an event with no peer instance (cache_unhealthy, the rtr_* events)
// never matches.
type ScopeTrigger struct {
	// Kind is the trigger type it was built from: vrf, peer_group, router
	// or peer.
	Kind  string
	Scope scope.Scope
}

// Matches returns true if the event's peer instance is in the scope.
func (t *ScopeTrigger) Matches(event Event) bool {
	x, ok := subjectOf(event)
	return ok && t.Scope.Matches(x)
}

func (t *ScopeTrigger) appliesTo(event Event) bool {
	_, ok := subjectOf(event)
	return ok
}

// subjectOf is the scope.Subject of event's peer instance: a peer_down
// event's PeerDown, or a route event's route. False for an event with
// neither.
func subjectOf(event Event) (scope.Subject, bool) {
	if event.Type == EventTypePeerDown {
		pd := event.PeerDown
		if pd == nil {
			return scope.Subject{}, false
		}
		return scope.Subject{Router: pd.Router.Unmap(), RouterName: event.RouterName, VRF: event.VRF,
			RD: pd.Distinguisher, PeerType: pd.PeerType, Peer: pd.Peer.Unmap(), PeerASN: pd.PeerASN,
			PeerGroups: event.PeerGroups}, true
	}
	r := event.Route
	if r == nil {
		return scope.Subject{}, false
	}
	return scope.Subject{Router: r.Router.Unmap(), RouterName: event.RouterName, VRF: event.VRF,
		RD: r.PeerDistinguisher, PeerType: r.PeerType, Peer: r.PeerAddr.Unmap(), PeerASN: r.PeerASN,
		PeerGroups: event.PeerGroups}, true
}
