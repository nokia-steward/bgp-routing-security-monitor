package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

var (
	// BMP session state: 1=up 0=down. Label: router (sysName or addr).
	BMPSessionState = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_bmp_session_state",
		Help: "BMP session state (1=up, 0=down).",
	}, []string{"router"})

	// BMP messages processed. Labels: router, msg_type.
	BMPMessagesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_bmp_messages_total",
		Help: "Total BMP messages processed.",
	}, []string{"router", "msg_type"})

	// BGP peer state via BMP: 1=established 0=down. Labels: router
	// (sysName, or its address), router_addr (BMP session source), peer,
	// peer_distinguisher (the VRF's RD; "" for a global-instance peer). The
	// same peer address on two routers, or in two VRFs, is two series.
	BMPPeerState = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_bmp_peer_state",
		Help: "BGP peer state as seen via BMP (1=established, 0=down).",
	}, []string{"router", "router_addr", "peer", "peer_distinguisher"})

	// eBGP sessions that are up, by which side announced a BGP Role (RFC
	// 9234) in its OPEN. Labels: router (as raven_bmp_peer_state), state
	// (BGPRoleStates).
	BGPRoleSessions = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_bgp_role_sessions",
		Help: "Number of eBGP sessions that are up, by which side announced a BGP Role (RFC 9234).",
	}, []string{"router", "state"})

	// Sessions that are up whose configured neighbor-role (aspa-peers or
	// peer-groups) is not the one their BGP Roles give. Labels: router (as
	// raven_bmp_peer_state), configured, negotiated (neighbor-role values).
	// The peers are in /api/v1/peers and the log, not in a label. A series
	// appears with its first mismatch and then stays, at 0 once resolved.
	BGPRoleMismatch = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_bgp_role_mismatch",
		Help: "Number of sessions that are up whose configured neighbor-role differs from the one their BGP Roles (RFC 9234) give.",
	}, []string{"router", "configured", "negotiated"})

	// NLRI RAVEN does not decode: MP_REACH_NLRI / MP_UNREACH_NLRI for an
	// address family other than IPv4 or IPv6 unicast. Counted, not
	// silently dropped. Labels: afi, safi (decimal).
	BMPUnsupportedNLRITotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_bmp_unsupported_nlri_total",
		Help: "Total MP_REACH/MP_UNREACH NLRI attributes not decoded, by AFI and SAFI.",
	}, []string{"afi", "safi"})

	// BGP UPDATEs in Route Monitoring that RFC 7606 classes as malformed,
	// one per UPDATE, labelled with the approach RAVEN applied (the
	// strongest the UPDATE's errors call for, RFC 7606 §3 (h)) and the
	// error that called for it. Labels: action, reason; both bounded (see
	// MalformedUpdateReasons).
	BMPMalformedUpdatesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_bmp_malformed_updates_total",
		Help: "Total malformed BGP UPDATEs received via BMP, by RFC 7606 action and reason.",
	}, []string{"action", "reason"})

	// Routes received over BMP whose AS_PATH was verified without a leading
	// copy of the monitored router's own AS: on Adj-RIB-In from an eBGP
	// peer, the first AS when it is the router's AS; on Loc-RIB, every
	// leading copy. FRR 10.2 reports paths this way. Counted once per
	// route announcement, not on revalidation. Label: router (sysName, or
	// its address when it sent none).
	BMPLeadingLocalASStrippedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_bmp_leading_local_as_stripped_total",
		Help: "Total routes received via BMP whose AS_PATH was verified without a leading copy of the router's own AS.",
	}, []string{"router"})

	// RTR session state: 1=connected 0=down. Label: cache.
	RTRSessionState = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_session_state",
		Help: "RTR session state (1=connected, 0=disconnected).",
	}, []string{"cache"})

	// VRPs loaded from RTR cache. Label: cache.
	RTRVRPCount = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_vrp_count",
		Help: "Number of VRPs loaded from RTR cache.",
	}, []string{"cache"})

	// ASPA records loaded from RTR cache. Label: cache.
	RTRASPACount = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_aspa_count",
		Help: "Number of ASPA records loaded from RTR cache.",
	}, []string{"cache"})

	// Unix timestamp of last successful RTR sync. Label: cache.
	RTRLastSync = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_last_sync_seconds",
		Help: "Unix timestamp of the last completed RTR sync (End of Data), whether or not the data changed.",
	}, []string{"cache"})

	// Unix timestamp of the last RTR sync that advanced the serial. Label: cache.
	RTRLastSerialChange = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_last_serial_change_seconds",
		Help: "Unix timestamp of the last RTR sync whose serial differed from the previous one.",
	}, []string{"cache"})

	// RTR data expiry: 1 when no sync has completed within the cache's
	// Expire Interval. Label: cache.
	RTRDataExpired = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_data_expired",
		Help: "1 if no RTR sync with the cache has completed within its Expire Interval, else 0.",
	}, []string{"cache"})

	// RTR protocol version of the current session. Label: cache.
	RTRProtocolVersion = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_protocol_version",
		Help: "RTR protocol version negotiated with the cache (0, 1 or 2; ASPA needs 2).",
	}, []string{"cache"})

	// Protocol errors RAVEN detected in what an RTR cache sent (RFC 8210 §12
	// error codes 6 and 7), one per erroneous PDU. Labels: cache, code. The
	// session goes on (see rtr.Client.applyVRP).
	RTRProtocolErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_rtr_protocol_errors_total",
		Help: "PDUs in error from the RTR cache, by RFC 8210 error code (7: duplicate announcement, 6: withdrawal of unknown record).",
	}, []string{"cache", "code"})

	// RTR anomalies detected by the adaptive detector. Labels: cache, severity.
	RTRAnomalyTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_rtr_anomaly_total",
		Help: "Total RTR anomalies detected, by severity.",
	}, []string{"cache", "severity"})

	// Data staleness (telemetry.DataTracker). Label: cache.
	//
	// RTRDataAge is how long the cache's current data set has been current:
	// since it was first current, for a return to earlier data. It grows
	// while the cache syncs without its data changing.
	RTRDataAge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_data_age_seconds",
		Help: "Seconds the RTR cache's current data set (VRPs and ASPAs) has been current, whatever its serial.",
	}, []string{"cache"})
	// RTRStale is 1 during a stale episode, on the series of the cache's
	// connection state when the episode began (cache_state: connected, a
	// cache serving frozen data; disconnected, one that cannot be reached
	// while its last data ages), and 0 on the other. Both are 0 when the
	// data is not stale.
	RTRStale = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_stale",
		Help: "1 while the RTR cache's data has gone unchanged for longer than its staleness threshold, on the series of its connection state when that began (cache_state connected or disconnected), else 0.",
	}, []string{"cache", "cache_state"})
	// RTRDataRegressions counts returns to an earlier data set.
	RTRDataRegressions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_rtr_data_regressions_total",
		Help: "Total syncs at which the RTR cache returned to a data set it had served earlier.",
	}, []string{"cache"})

	// Unix timestamp of the most recent RTR anomaly detected. Label: cache.
	RTRAnomalyLastTimestamp = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_anomaly_last_timestamp",
		Help: "Unix timestamp of the most recent RTR anomaly detected.",
	}, []string{"cache"})

	// raven rtr monitor with several caches: the items a cache has disagreed
	// with the other compared caches on for longer than the settle window,
	// attributed to it. Labels: cache, kind (telemetry.DivergenceKinds).
	RTRDivergentItems = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_divergent_items",
		Help: "Items (VRPs, ASPA customer ASes) a cache persistently disagrees with the other compared RTR caches on, by kind (raven rtr monitor with several --cache).",
	}, []string{"cache", "kind"})

	// raven rtr monitor with several caches: 1 while the cache is in the
	// comparison (connected, and synced in its current session), 0
	// otherwise. Label: cache.
	RTRCompared = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_rtr_compared",
		Help: "1 while the RTR cache is in the cross-cache comparison (connected and synced in its current session), 0 otherwise (raven rtr monitor with several --cache).",
	}, []string{"cache"})

	// raven rtr monitor with several caches and --divergence-dir: the
	// lists of a cache's differences, by why they were made (divergence,
	// data_regressed, signal) and what became of them: written; failed,
	// the file could not be written; dropped, too many lists were waiting
	// to be written or the monitor was stopping. Labels: cache, reason,
	// result.
	RTRDivergenceFiles = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_rtr_divergence_files_total",
		Help: "Lists of an RTR cache's differences for --divergence-dir, by reason (divergence, data_regressed, signal) and result (written, failed, dropped) (raven rtr monitor with several --cache).",
	}, []string{"cache", "reason", "result"})

	// Route counts by security posture, AFI and RIB: the routes the routers
	// receive (rib adj-rib-in-pre, adj-rib-in-post) and select (loc-rib),
	// each RIB apart, so that a route reported in two RIBs is never added
	// up by accident: filter on rib. Adj-RIB-Out routes have their own
	// gauge. Labels: posture, afi, rib (RouteRIBs), vrf (VRFLabels: each
	// configured VRF name, global and unnamed, so bounded by config).
	RoutesTotal = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_routes_total",
		Help: "Number of routes by security posture, address family, RIB (adj-rib-in-pre, adj-rib-in-post, loc-rib) and VRF (configured names, global, unnamed).",
	}, []string{"posture", "afi", "rib", "vrf"})

	// ASPA verifications run, on ingest and on revalidation. Labels:
	// procedure (upstream, downstream), source (default, config-address,
	// config-asn, peer-group, bgp-role), state (Valid, Invalid, Unknown,
	// Unverifiable).
	ASPAValidationsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_aspa_validations_total",
		Help: "Total ASPA AS_PATH verifications, by procedure, procedure source and result.",
	}, []string{"procedure", "source", "state"})

	// Wall time of revalidation passes after RTR updates, from start to
	// finish (the pass is interleaved with ingest). Label: mode
	// (incremental, full).
	RevalidationDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "raven_revalidation_duration_seconds",
		Help:    "Duration of route revalidation passes after RTR updates, by mode.",
		Buckets: []float64{.001, .01, .1, .5, 1, 2.5, 5, 10, 30, 60, 120},
	}, []string{"mode"})

	// RTR update impact (raven rtr impact): one observation per RTR update
	// that changed a cache's data. Label cache, as every raven_rtr_* metric
	// (its value is the cache_id). Every other label takes values from a
	// fixed set, so a cache has at most 76 counter series and one
	// histogram; prefixes and ASNs are never labels.

	// RTR updates. Labels: cache, sync_type (incremental, full, none: an
	// aspa_availability pass).
	RTRUpdatesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_rtr_updates_total",
		Help: "RTR updates that changed a cache's data, by sync type.",
	}, []string{"cache", "sync_type"})

	// Records RTR updates changed at their cache. Labels: cache, kind
	// (vrp, aspa), op (announced, withdrawn for vrp; added, changed,
	// removed for aspa).
	RTRUpdateRecordsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_rtr_update_records_total",
		Help: "Records RTR updates changed at their cache, by kind and operation.",
	}, []string{"cache", "kind", "op"})

	// Masked changes: records an update changed at its cache that left the
	// union of caches as it was. Labels: cache, kind (vrp_withdrawn,
	// vrp_announced, aspa).
	RTRUpdateMaskedRecordsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_rtr_update_masked_records_total",
		Help: "Records RTR updates changed at their cache that another cache masked, by kind.",
	}, []string{"cache", "kind"})

	// Routes RTR updates moved, by state transition. Labels: cache,
	// dimension (rov, aspa, posture), from, to. Created on first use: at
	// most 62 per cache (12 ROV, 20 ASPA, 30 posture transitions).
	RTRUpdateRouteTransitionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_rtr_update_route_transitions_total",
		Help: "Routes RTR updates moved, by dimension and state transition.",
	}, []string{"cache", "dimension", "from", "to"})

	// Routes RTR updates moved, by class (coverage_lost, newly_invalid,
	// coverage_gained, invalid_cleared). Label: cache.
	RTRUpdateRouteClassesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_rtr_update_route_classes_total",
		Help: "Routes RTR updates moved, by class of change.",
	}, []string{"cache", "class"})

	// Routes each RTR update moved. Label: cache.
	RTRUpdateRoutesChanged = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "raven_rtr_update_routes_changed",
		Help:    "Routes each RTR update changed the ROV state, ASPA state or posture of.",
		Buckets: []float64{0, 1, 10, 100, 1000, 10000, 100000, 1000000},
	}, []string{"cache"})

	// Routes handled by revalidation passes. Labels: mode (incremental,
	// full), result (checked, changed).
	RevalidationRoutesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_revalidation_routes_total",
		Help: "Total routes revalidated after RTR updates, and how many of them changed, by mode.",
	}, []string{"mode", "result"})

	// BMP connections closed at accept, before reading anything. Label:
	// reason (not_allowed: source outside bmp.allowed-routers;
	// bad_remote_addr: the source address could not be read).
	BMPRejectedConnectionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_bmp_rejected_connections_total",
		Help: "Total BMP connections rejected at accept, by reason.",
	}, []string{"reason"})

	// Adj-RIB-Out pre-policy routes (RFC 8671: what the routers send their
	// peers) by security posture and AFI. Kept out of raven_routes_total,
	// which counts what the routers receive, so that sums over it never
	// mix the two directions. Labels: posture, afi.
	AdjRIBOutRoutesTotal = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_adj_rib_out_routes_total",
		Help: "Number of Adj-RIB-Out pre-policy routes by security posture and address family.",
	}, []string{"posture", "afi"})

	// Routes in the route table by RIB, the RIBs raven_routes_total counts,
	// each apart: sum over the RIBs of the default view (adj-rib-in-pre and
	// loc-rib) for what route queries return. Labels: rib (RouteRIBs), vrf
	// (as raven_routes_total).
	RouteTableSize = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "raven_route_table_size",
		Help: "Number of routes in the route table by RIB (adj-rib-in-pre, adj-rib-in-post, loc-rib) and VRF (configured names, global, unnamed).",
	}, []string{"rib", "vrf"})

	// External global-visibility correlations. Labels: source (e.g.
	// "ripestat"), result (match, divergent, local_only, inconclusive).
	GlobalCheckTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_global_check_total",
		Help: "Total external global-visibility correlations, by source and consensus result.",
	}, []string{"source", "result"})

	// Global-visibility lookups suppressed by the local rate limiter before
	// any provider was contacted. Label: source (e.g. "ripestat").
	//
	// Separate from raven_global_check_total on purpose: a rate-limit
	// rejection is a policy decision costing no network call, and folding it
	// into the inconclusive result label made it indistinguishable from a
	// provider RAVEN genuinely could not reach.
	GlobalCheckRateLimited = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_global_check_rate_limited_total",
		Help: "Total external global-visibility lookups suppressed by the local rate limiter, by source.",
	}, []string{"source"})

	// Global-visibility lookups the provider served from its in-process cache
	// without a network round-trip. Label: source (e.g. "ripestat").
	//
	// Like the rate-limited counter, this keeps a non-network event off
	// raven_global_check_latency_seconds while leaving cache activity
	// visible: rate(cache_hits) / rate(check_total) is the cache hit ratio.
	GlobalCheckCacheHits = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_global_check_cache_hits_total",
		Help: "Total global-visibility lookups served from the in-process cache, by source.",
	}, []string{"source"})

	// Latency of a global-visibility correlation that actually went to the
	// provider, successful or not.
	//
	// Cache hits and rate-limited lookups are both excluded: neither made a
	// network round-trip, and their near-zero timings would pull p50/p95
	// toward zero whenever the cache is warm, masking exactly the provider
	// latency degradation an operator alerts on.
	GlobalCheckLatency = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "raven_global_check_latency_seconds",
		Help:    "Latency of external global-visibility correlations in seconds.",
		Buckets: []float64{.001, .005, .025, .1, .25, .5, 1, 2.5, 5, 10},
	})
)

// Label values with a known, fixed set. Their series are created at 0 when
// the package loads, so a scrape shows 0 rather than nothing before the first
// increment and an alert can tell "none yet" from "not exported".
var (
	// RouteRIBs are the rib label values of raven_routes_total and
	// raven_route_table_size.
	RouteRIBs = []string{"adj-rib-in-pre", "adj-rib-in-post", "loc-rib"}
	// Postures and AFIs are the posture and afi label values of
	// raven_routes_total and raven_adj_rib_out_routes_total: every posture,
	// best to worst (types.Postures).
	Postures = types.PostureStrings()
	AFIs     = []string{"ipv4", "ipv6"}
	// DefaultVRFLabels are the vrf label values that exist with no VRFs
	// configured: global (distinguisher 0) and unnamed (every RD no
	// configured VRF names). InitVRFs adds the configured names.
	DefaultVRFLabels = []string{"global", "unnamed"}
)

const (
	RejectReasonNotAllowed    = "not_allowed"
	RejectReasonBadRemoteAddr = "bad_remote_addr"

	// raven_bmp_malformed_updates_total actions: the RFC 7606 §2
	// approaches, weakest first.
	MalformedActionAttributeDiscard = "attribute_discard"
	MalformedActionTreatAsWithdraw  = "treat_as_withdraw"
	MalformedActionSessionReset     = "session_reset"

	// raven_bmp_malformed_updates_total reasons.
	MalformedReasonASPath           = "as_path"           // truncated, zero-length or unknown segment (§7.2)
	MalformedReasonAttrLength       = "attr_length"       // attribute running past the path attributes (§4)
	MalformedReasonAttrFlags        = "attr_flags"        // Optional/Transitive bits wrong (§3 (c))
	MalformedReasonOrigin           = "origin"            // §7.1
	MalformedReasonNextHop          = "next_hop"          // §7.3
	MalformedReasonMED              = "med"               // §7.4
	MalformedReasonLocalPref        = "local_pref"        // §7.5, from an internal peer
	MalformedReasonCommunities      = "communities"       // §7.8
	MalformedReasonOriginatorID     = "originator_id"     // §7.9, from an internal peer
	MalformedReasonClusterList      = "cluster_list"      // §7.10, from an internal peer
	MalformedReasonLargeCommunities = "large_communities" // RFC 8092 §6
	MalformedReasonMissingMandatory = "missing_mandatory" // §3 (d)
	MalformedReasonAS4Path          = "as4_path"          // RFC 6793 §6
	MalformedReasonAS4Aggregator    = "as4_aggregator"    // RFC 6793 §6
	MalformedReasonDuplicateAttr    = "duplicate_attr"    // §3 (g), all but the first discarded
	MalformedReasonNLRI             = "nlri"              // NLRI or Withdrawn Routes syntactically incorrect (§5.3)
	MalformedReasonMPReach          = "mp_reach"          // MP_REACH_NLRI too short or flags wrong (§5.3)
	MalformedReasonMPReachNextHop   = "mp_reach_next_hop" // next hop length not as expected (§7.11)
	MalformedReasonMPUnreach        = "mp_unreach"        // MP_UNREACH_NLRI too short or flags wrong (§5.3)
	MalformedReasonDuplicateMP      = "duplicate_mp"      // MP_REACH/MP_UNREACH more than once (§3 (g))
	MalformedReasonUpdateLength     = "update_length"     // UPDATE length fields overflow the message (§3 (b))

	RevalidationModeIncremental = "incremental"
	RevalidationModeFull        = "full"
	RevalidationResultChecked   = "checked"
	RevalidationResultChanged   = "changed"
)

// MalformedUpdateReasons lists, per action, the reasons that can carry it:
// the series of raven_bmp_malformed_updates_total. A treat-as-withdraw
// error in an UPDATE with no reachable NLRI is escalated to session reset
// (RFC 7606 §5.2), so those reasons appear under both.
var MalformedUpdateReasons = map[string][]string{
	MalformedActionAttributeDiscard: {MalformedReasonAS4Path, MalformedReasonAS4Aggregator, MalformedReasonDuplicateAttr},
	MalformedActionTreatAsWithdraw:  treatAsWithdrawReasons,
	MalformedActionSessionReset: append([]string{MalformedReasonNLRI, MalformedReasonMPReach,
		MalformedReasonMPReachNextHop, MalformedReasonMPUnreach, MalformedReasonDuplicateMP,
		MalformedReasonUpdateLength}, treatAsWithdrawReasons...),
}

// The states of raven_bgp_role_sessions: who announced a BGP Role. Invalid
// is a role RAVEN cannot use on either side, or two that do not correspond
// (RFC 9234 §4.2).
const (
	BGPRoleStateBoth    = "both"
	BGPRoleStateLocal   = "local"  // the monitored router only
	BGPRoleStateRemote  = "remote" // the neighbor only
	BGPRoleStateNone    = "none"
	BGPRoleStateInvalid = "invalid"
)

// BGPRoleStates lists every state of raven_bgp_role_sessions.
var BGPRoleStates = []string{BGPRoleStateBoth, BGPRoleStateLocal, BGPRoleStateRemote, BGPRoleStateNone, BGPRoleStateInvalid}

var treatAsWithdrawReasons = []string{MalformedReasonASPath, MalformedReasonAttrLength, MalformedReasonAttrFlags,
	MalformedReasonOrigin, MalformedReasonNextHop, MalformedReasonMED, MalformedReasonLocalPref,
	MalformedReasonCommunities, MalformedReasonOriginatorID, MalformedReasonClusterList,
	MalformedReasonLargeCommunities, MalformedReasonMissingMandatory}

func init() {
	for action, reasons := range MalformedUpdateReasons {
		for _, reason := range reasons {
			BMPMalformedUpdatesTotal.WithLabelValues(action, reason)
		}
	}
	for _, reason := range []string{RejectReasonNotAllowed, RejectReasonBadRemoteAddr} {
		BMPRejectedConnectionsTotal.WithLabelValues(reason)
	}
	for _, mode := range []string{RevalidationModeIncremental, RevalidationModeFull} {
		RevalidationDuration.WithLabelValues(mode)
		for _, result := range []string{RevalidationResultChecked, RevalidationResultChanged} {
			RevalidationRoutesTotal.WithLabelValues(mode, result)
		}
	}
	for _, posture := range Postures {
		for _, afi := range AFIs {
			AdjRIBOutRoutesTotal.WithLabelValues(posture, afi)
		}
	}
	InitVRFs(DefaultVRFLabels)
}

// InitVRFs creates the route count series of each vrf label value in vrfs
// at 0: raven serve calls it with every configured VRF name, global and
// unnamed.
func InitVRFs(vrfs []string) {
	for _, vrf := range vrfs {
		for _, rib := range RouteRIBs {
			RouteTableSize.WithLabelValues(rib, vrf)
		}
		for _, posture := range Postures {
			for _, afi := range AFIs {
				for _, rib := range RouteRIBs {
					RoutesTotal.WithLabelValues(posture, afi, rib, vrf)
				}
			}
		}
	}
}

// SetRTRData sets cache's data age and stale flags: staleState is the stale
// episode's cache_state ("connected" or "disconnected"), empty when the
// data is not stale.
func SetRTRData(cache string, age time.Duration, staleState string) {
	RTRDataAge.WithLabelValues(cache).Set(age.Seconds())
	for _, state := range []string{"connected", "disconnected"} {
		v := 0.0
		if state == staleState {
			v = 1
		}
		RTRStale.WithLabelValues(cache, state).Set(v)
	}
}

// RTR update impact label values.
var (
	RTRUpdateSyncTypes   = []string{"incremental", "full", "none"}
	RTRUpdateRecordOps   = [][2]string{{"vrp", "announced"}, {"vrp", "withdrawn"}, {"aspa", "added"}, {"aspa", "changed"}, {"aspa", "removed"}}
	RTRUpdateMaskedKinds = []string{"vrp_withdrawn", "vrp_announced", "aspa"}
	RTRUpdateClasses     = []string{"coverage_lost", "newly_invalid", "coverage_gained", "invalid_cleared"}
)

// InitRTRUpdateImpact creates cache's RTR update impact series, other than
// the transitions, at 0, so they exist before its first update.
func InitRTRUpdateImpact(cache string) {
	for _, st := range RTRUpdateSyncTypes {
		RTRUpdatesTotal.WithLabelValues(cache, st)
	}
	for _, op := range RTRUpdateRecordOps {
		RTRUpdateRecordsTotal.WithLabelValues(cache, op[0], op[1])
	}
	for _, k := range RTRUpdateMaskedKinds {
		RTRUpdateMaskedRecordsTotal.WithLabelValues(cache, k)
	}
	for _, c := range RTRUpdateClasses {
		RTRUpdateRouteClassesTotal.WithLabelValues(cache, c)
	}
	RTRUpdateRoutesChanged.WithLabelValues(cache)
}
