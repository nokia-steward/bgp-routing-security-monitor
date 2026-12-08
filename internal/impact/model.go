// Package impact reports, for every RTR update raven serve applies, which
// records it changed at its cache and which routes it moved: RTR update
// impact (design/rtr-impact.md). A Collector follows one revalidation pass,
// fed by the pass's OnChange hook, and makes one Record per update the pass
// covers; History keeps the last records for /api/v1/rtr/impact and
// raven rtr impact.
//
// Field names follow the provenance names of raven explain (cache_id,
// serial, session_id) and the RP-health summary (design/rp-health-
// federation.md), so the summary can embed an "impact" block as is.
package impact

import (
	"cmp"
	"slices"
	"time"
)

// SchemaVersion is the record format's version (schema/rtr-impact.v1.json).
const SchemaVersion = 1

// Anomaly window values: whether the anomaly detector evaluates the update.
// It skips full syncs, which report a whole data set rather than a change
// (telemetry.Detector.ObserveSyncEvent); impact reports them all the same.
const (
	WindowIncluded         = "included"
	WindowExcludedFullSync = "excluded_full_sync"
	WindowNotApplicable    = "not_applicable" // no sync: aspa_availability
)

// Attribution values.
const (
	// AttributionExact: every change the record counts is this update's
	// alone.
	AttributionExact = "exact"
	// AttributionShared: the pass covered several updates, and some route
	// this record counts another of them could have moved as well.
	AttributionShared = "shared"
)

// Record is one RTR update's impact.
type Record struct {
	SchemaVersion int    `json:"schema_version"`
	UpdateID      string `json:"update_id"`
	// Seq is monotonic per raven serve process; restored records keep
	// theirs and new ones continue after the highest.
	Seq     uint64 `json:"seq"`
	Cause   string `json:"cause"`
	CacheID string `json:"cache_id"`

	SessionID         uint16  `json:"session_id"`
	PreviousSessionID *uint16 `json:"previous_session_id"`
	SessionChanged    bool    `json:"session_changed"`
	SerialFrom        *uint32 `json:"serial_from"`
	SerialTo          uint32  `json:"serial_to"`
	// SyncType is incremental or full; null for aspa_availability.
	SyncType        *string   `json:"sync_type"`
	FullSyncReason  *string   `json:"full_sync_reason"`
	ProtocolVersion uint8     `json:"protocol_version"`
	EndOfDataAt     time.Time `json:"end_of_data_at"`
	RevalidatedAt   time.Time `json:"revalidated_at"`
	AnomalyWindow   string    `json:"anomaly_window"`

	Records Records `json:"records"`
	Masked  Masked  `json:"masked"`
	Impact  Impact  `json:"impact"`
}

// Records is what the update changed in its cache's own records.
type Records struct {
	// DataFingerprintFrom and DataFingerprintTo are the cache's data
	// fingerprints before and after (the data_fingerprint of RTR
	// telemetry; From is null before the cache's first sync). Equal: the
	// update left the cache's data as it was, a reset to the same data
	// say. This is store.Fingerprint, an order-independent 128-bit sum of
	// record hashes, kept per cache in O(1) per record; it is not the
	// SHA-256 vrp_digest/aspa_digest of the RP-health summary.
	DataFingerprintFrom *string     `json:"data_fingerprint_from"`
	DataFingerprintTo   string      `json:"data_fingerprint_to"`
	VRP                 VRPRecords  `json:"vrp"`
	ASPA                ASPARecords `json:"aspa"`
}

// VRPRecords is the update's VRP change at its cache.
type VRPRecords struct {
	Announced      int   `json:"announced"`
	Withdrawn      int   `json:"withdrawn"`
	TotalBefore    int   `json:"total_before"`
	TotalAfter     int   `json:"total_after"`
	AnnouncedItems []VRP `json:"announced_items"`
	WithdrawnItems []VRP `json:"withdrawn_items"`
	ItemsTruncated bool  `json:"items_truncated"`
}

// VRP is a VRP in a record.
type VRP struct {
	Prefix    string `json:"prefix"`
	ASN       uint32 `json:"asn"`
	MaxLength uint8  `json:"max_length"`
}

// ASPARecords is the update's ASPA change at its cache.
type ASPARecords struct {
	Added          int        `json:"added"`
	Changed        int        `json:"changed"`
	Removed        int        `json:"removed"`
	TotalBefore    int        `json:"total_before"`
	TotalAfter     int        `json:"total_after"`
	Items          []ASPAItem `json:"items"`
	ItemsTruncated bool       `json:"items_truncated"`
}

// ASPAItem is one customer whose record changed, as a provider diff.
type ASPAItem struct {
	CustomerASN          uint32   `json:"customer_asn"`
	Change               string   `json:"change"`
	ProvidersAdded       []uint32 `json:"providers_added"`
	ProvidersRemoved     []uint32 `json:"providers_removed"`
	ProvidersBeforeCount int      `json:"providers_before_count"`
	ProvidersAfterCount  int      `json:"providers_after_count"`
}

// Masked is the update's changes that left the union of caches as it was.
type Masked struct {
	// CachesCompared is how many other caches had synced: 0 means there
	// was nothing to compare with, not that nothing was masked.
	CachesCompared          int          `json:"caches_compared"`
	VRPWithdrawnStillHeld   int          `json:"vrp_withdrawn_still_held"`
	VRPAnnouncedAlreadyHeld int          `json:"vrp_announced_already_held"`
	ASPAMasked              int          `json:"aspa_masked"`
	Items                   []MaskedItem `json:"items"`
	ItemsTruncated          bool         `json:"items_truncated"`
}

// MaskedItem is one masked change and the caches still holding the record
// ("snapshot" for data restored from a snapshot).
type MaskedItem struct {
	Kind        string   `json:"kind"`
	VRP         *VRP     `json:"vrp,omitempty"`
	CustomerASN uint32   `json:"customer_asn,omitempty"`
	HeldBy      []string `json:"held_by"`
}

// Impact is the route side of the update.
type Impact struct {
	Attribution string   `json:"attribution"`
	SharedWith  []string `json:"shared_with"`
	Pass        Pass     `json:"pass"`
	// RoutesChanged counts routes, in every RIB, whose ROV state, ASPA
	// state or posture changed; DefaultViewRoutesChanged those in the
	// default view (types.DefaultView).
	RoutesChanged            int          `json:"routes_changed"`
	DefaultViewRoutesChanged int          `json:"default_view_routes_changed"`
	Classes                  Classes      `json:"classes"`
	Transitions              []Transition `json:"transitions"`
	TopVRPs                  []VRPImpact  `json:"top_vrps"`
	ByPeer                   []PeerImpact `json:"by_peer"`
	// ByVRF counts the changed routes per VRF (vrf.Label: a configured
	// name, global or unnamed), every VRF with any; bounded by config.
	ByVRF         []VRFImpact    `json:"by_vrf"`
	TopPrefixes   []PrefixImpact `json:"top_prefixes"`
	TopOriginASNs []ASNImpact    `json:"top_origin_asns"`
	// ListsTruncated: some list above held more entries than it shows.
	ListsTruncated bool `json:"lists_truncated"`

	// peersByVRF holds, per VRF label, that VRF's top peers (at most top
	// each), so that ForVRFs can list a VRF's peers even when none of
	// them is in the overall by_peer. Not part of the JSON.
	peersByVRF map[string][]PeerImpact
	vrfCut     map[string]bool // VRFs whose peersByVRF list was cut at top
	top        int
	// TopListsApproximate: top_vrps, top_prefixes or top_origin_asns
	// came from a bounded counter that had to evict, so their counts may
	// be overestimates (space-saving).
	TopListsApproximate bool `json:"top_lists_approximate"`
}

// Pass is the revalidation pass the update's changes came from: its own
// counters, as the "re-validation complete" log line has them.
type Pass struct {
	Mode              string `json:"mode"`
	Candidates        int    `json:"candidates"`
	Revalidated       int    `json:"revalidated"`
	Changed           int    `json:"changed"`
	SkippedSuperseded int    `json:"skipped_superseded"`
	ASPAScanned       int    `json:"aspa_scanned"`
	TookNs            int64  `json:"took_ns"`
}

// Classes counts routes by what a change means; a route counts once in each
// class any of its dimensions puts it in.
type Classes struct {
	// CoverageLost: ROV valid or invalid to not_found, or ASPA valid or
	// invalid to unknown: the data that decided the route disappeared. A
	// hijack that stops being flagged (invalid to not_found) is lost
	// protection, not an improvement.
	CoverageLost int `json:"coverage_lost"`
	// NewlyInvalid: to invalid, in ROV or ASPA.
	NewlyInvalid int `json:"newly_invalid"`
	// CoverageGained: ROV not_found to valid, ASPA unknown to valid.
	CoverageGained int `json:"coverage_gained"`
	// InvalidCleared: invalid to valid, in ROV or ASPA.
	InvalidCleared int `json:"invalid_cleared"`
}

// Transition dimensions.
const (
	DimensionROV     = "rov"
	DimensionASPA    = "aspa"
	DimensionPosture = "posture"
)

// Transition counts routes whose state in one dimension went from From to
// To. ROV and ASPA states are snake_case (not_found); postures keep their
// names (origin-only).
type Transition struct {
	Dimension string `json:"dimension"`
	From      string `json:"from"`
	To        string `json:"to"`
	Routes    int    `json:"routes"`
}

// VRPImpact is a VRP that left (withdrawn) or joined (announced) the
// covering set of Routes changed routes: the records that moved the most
// routes, the update's blast radius per record.
type VRPImpact struct {
	VRP    VRP    `json:"vrp"`
	Change string `json:"change"`
	Routes int    `json:"routes"`
}

// PeerImpact is the changed routes of one router and peer.
type PeerImpact struct {
	Router     string `json:"router"`
	RouterName string `json:"router_name,omitempty"`
	// VRF is the peer instance's VRF: a configured vrfs name, global for
	// distinguisher 0, or "" when no configured VRF names its RD, which
	// PeerDistinguisher then gives. PeerType is the BMP peer type.
	VRF               string         `json:"vrf"`
	PeerDistinguisher string         `json:"peer_distinguisher,omitempty"`
	PeerType          string         `json:"peer_type"`
	Peer              string         `json:"peer"`
	PeerASN           uint32         `json:"peer_asn"`
	RoutesChanged     int            `json:"routes_changed"`
	ByRIB             map[string]int `json:"by_rib"`
	Transitions       []Transition   `json:"transitions"`
}

// VRFImpact is the changed routes of one VRF.
type VRFImpact struct {
	VRF    string `json:"vrf"` // a configured name, global or unnamed
	Routes int    `json:"routes"`
}

// ForVRFs returns im with by_peer listing only the peers of the VRFs named
// (vrf.Label values: configured names, global, unnamed), at most as many
// as by_peer holds, busiest first. Every other field is im's. With no
// names it returns im unchanged.
func (im Impact) ForVRFs(vrfs []string) Impact {
	if len(vrfs) == 0 {
		return im
	}
	var peers []PeerImpact
	for _, v := range vrfs {
		peers = append(peers, im.peersByVRF[v]...)
		if im.vrfCut[v] {
			im.ListsTruncated = true
		}
	}
	slices.SortStableFunc(peers, comparePeerImpacts)
	if len(peers) > im.top {
		peers = peers[:im.top]
		im.ListsTruncated = true
	}
	if peers == nil {
		peers = []PeerImpact{}
	}
	im.ByPeer = peers
	return im
}

// comparePeerImpacts orders by_peer: most routes changed first, then by
// router, VRF RD and peer.
func comparePeerImpacts(x, y PeerImpact) int {
	if c := cmp.Compare(y.RoutesChanged, x.RoutesChanged); c != 0 {
		return c
	}
	if c := cmp.Compare(x.Router, y.Router); c != 0 {
		return c
	}
	if c := cmp.Compare(x.PeerDistinguisher, y.PeerDistinguisher); c != 0 {
		return c
	}
	if c := cmp.Compare(x.Peer, y.Peer); c != 0 {
		return c
	}
	return cmp.Compare(x.PeerASN, y.PeerASN)
}

// PrefixImpact is the changed routes of one prefix and origin.
type PrefixImpact struct {
	Prefix      string   `json:"prefix"`
	OriginASN   uint32   `json:"origin_asn"`
	Routes      int      `json:"routes"`
	Transitions []string `json:"transitions,omitempty"`
}

// ASNImpact is the changed routes of one origin AS.
type ASNImpact struct {
	ASN    uint32 `json:"asn"`
	Routes int    `json:"routes"`
}

// Response is the /api/v1/rtr/impact answer: the matching records, newest
// first.
type Response struct {
	SchemaVersion int           `json:"schema_version"`
	History       HistoryStatus `json:"history"`
	Updates       []Record      `json:"updates"`
}

// HistoryStatus says how much history raven serve keeps and holds.
type HistoryStatus struct {
	Capacity int        `json:"capacity"`
	Held     int        `json:"held"`
	OldestAt *time.Time `json:"oldest_at"`
}
