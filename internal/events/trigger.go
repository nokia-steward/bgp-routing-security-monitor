package events

import (
	"net/netip"
	"slices"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Trigger evaluates an Event and reports whether the associated rule should fire.
type Trigger interface {
	Matches(event Event) bool
}

// PostureTrigger fires when NewPosture matches any of the configured postures.
// It evaluates current steady state, not transitions.
type PostureTrigger struct {
	Postures []types.SecurityPosture
}

// Matches returns true if event.NewPosture is in the configured posture list.
func (t *PostureTrigger) Matches(event Event) bool {
	return slices.Contains(t.Postures, event.NewPosture)
}

// PostureChangeTrigger fires when OldPosture != NewPosture and NewPosture
// matches any of the configured postures. It catches transitions, not steady state.
type PostureChangeTrigger struct {
	Postures []types.SecurityPosture
}

// Matches returns true when the event represents a posture transition to one of the
// configured postures.
func (t *PostureChangeTrigger) Matches(event Event) bool {
	return event.OldPosture != event.NewPosture && slices.Contains(t.Postures, event.NewPosture)
}

// PrefixTrigger fires when the event's route prefix falls within the configured
// supernet (the route prefix is equal to or more specific than the supernet).
type PrefixTrigger struct {
	// Supernet is the covering prefix; any contained or identical prefix matches.
	Supernet netip.Prefix
}

// Matches returns true if the event's route prefix is covered by the supernet.
func (t *PrefixTrigger) Matches(event Event) bool {
	if event.Route == nil {
		return false
	}
	p := event.Route.Prefix
	return t.Supernet.Bits() <= p.Bits() && t.Supernet.Contains(p.Addr())
}

// RIBTrigger fires when the event's route is in one of the configured RIBs.
// A router that sends several RIBs fires a rule once per RIB; in a compound
// trigger it keeps the rule to some of them.
type RIBTrigger struct {
	RIBs types.RIBSet
}

// Matches returns true if the event's route is in one of the RIBs.
func (t *RIBTrigger) Matches(event Event) bool {
	return event.Route != nil && t.RIBs.Has(event.Route.RIBType)
}

// ASNTrigger fires when the event's route involves one of the configured ASNs.
// Match controls the scope: "origin" (default) checks only route.OriginASN();
// "path" checks every ASN in the full AS path.
type ASNTrigger struct {
	ASNs  []uint32
	Match string
}

// Matches returns true when the route involves one of the configured ASNs.
func (t *ASNTrigger) Matches(event Event) bool {
	if event.Route == nil {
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
	ASNs []uint32
}

// Matches returns true when the route is origin-invalid and a covering VRP
// authorises one of the protected ASNs for the route's prefix.
func (t *ProtectedASNTrigger) Matches(event Event) bool {
	if event.Route == nil {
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

// Matches returns true if event.Source is in the configured list.
func (t *SourceTrigger) Matches(event Event) bool {
	return slices.Contains(t.Sources, event.Source)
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

// CompoundTrigger combines multiple sub-triggers with AND or OR logic.
type CompoundTrigger struct {
	// Op is "and" (all must match) or "or" (any must match). Defaults to "and".
	Op       string
	Triggers []Trigger
}

// Matches evaluates sub-triggers according to the configured operator.
func (t *CompoundTrigger) Matches(event Event) bool {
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
