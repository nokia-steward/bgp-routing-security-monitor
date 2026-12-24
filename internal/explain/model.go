// Package explain says why RAVEN gave a route its ROV state, ASPA state and
// posture: an ordered list of checks, each with its source, state, reason and
// check-specific detail, the posture derived from them, provenance naming
// the RTR caches whose data decided, and hints. It is generic over checks so
// that it can become the route annotation model; only the rov and aspa
// detail types are specific to one kind. See design/explain.md.
package explain

import "time"

// SchemaVersion is the version of the JSON this package emits. Within a
// version changes are additive only.
const SchemaVersion = 1

// Response is the answer of /api/v1/routes/explain and of
// raven explain --format json: one Explanation per matching route.
type Response struct {
	SchemaVersion int `json:"schema_version"`
	// EvaluatedAt is when the routes were explained: RFC 3339 in UTC with
	// trailing zeros trimmed, as the NDJSON v1 contract has timestamps.
	EvaluatedAt time.Time     `json:"evaluated_at"`
	Routes      []Explanation `json:"routes"`
}

// Explanation is why one route has its annotations.
type Explanation struct {
	Route RouteRef `json:"route"`
	// Settings says where each validation setting the route got came
	// from: its peer groups, aspa-peers, or validation.*.
	Settings Settings          `json:"settings"`
	Checks   []Check           `json:"checks"` // in evaluation order
	Posture  PostureDerivation `json:"posture"`
	// Hints are advice derived from the checks. Generic: any check may add
	// its own code.
	Hints []Hint `json:"hints,omitempty"`
	// Stored is the annotation on the route when it differs from Checks:
	// revalidation after an RTR update has not reached the route yet.
	Stored *StoredAnnotation `json:"stored,omitempty"`
}

// RouteRef identifies the route, as /api/v1/routes lists it.
type RouteRef struct {
	Prefix            string   `json:"prefix"`
	Router            string   `json:"router"`
	RouterName        string   `json:"router_name,omitempty"`
	VRF               string   `json:"vrf"` // as /api/v1/routes gives it; set by the API
	PeerDistinguisher string   `json:"peer_distinguisher,omitempty"`
	PeerType          string   `json:"peer_type"`
	PeerAddr          string   `json:"peer"`
	PeerASN           uint32   `json:"peer_asn"`
	PathID            uint32   `json:"path_id,omitempty"`
	RIB               string   `json:"rib"`
	OriginASN         uint32   `json:"origin_asn"`
	ASPath            []uint32 `json:"as_path"` // as received
	NextHop           string   `json:"next_hop"`
	Timestamp         string   `json:"timestamp,omitempty"` // RFC 3339, UTC
}

// Settings are the validation settings a route got, each with its source.
type Settings struct {
	// PeerGroups are the peer groups the route's peer matched, in config
	// order; omitted when none did.
	PeerGroups []string `json:"peer_groups,omitempty"`
	ROV        Setting  `json:"rov"`  // on | off
	ASPA       Setting  `json:"aspa"` // on | off
	// NeighborRole is the neighbor-role that chose the ASPA procedure:
	// provider, customer, peer, rs or rs-client, from config or, with
	// aspa-default-procedure auto, the session's BGP Roles; "" when none did
	// (aspa-default-procedure chose it).
	NeighborRole Setting `json:"neighbor_role"`
	// PrivateOriginAS is the AS a whole-private path is validated as
	// ("" and "not set" when no group sets it); PrivateOriginMode is
	// nearest-public or all-private (nearest-public "by default" when no
	// group sets it).
	PrivateOriginAS   Setting `json:"private_origin_as"`
	PrivateOriginMode Setting `json:"private_origin_mode"`
}

// Setting is one setting's value and where it came from: "peer group
// <name>", "validation.rov", "validation.aspa", "validation.aspa-peers
// address <addr>", "validation.aspa-peers asn <n>",
// "validation.aspa-default-procedure", "not applicable: Adj-RIB-Out",
// "not set" or "default".
type Setting struct {
	Value string `json:"value"`
	From  string `json:"from"`
}

// The check kinds. A kind selects the detail type and its JSON key; later
// kinds (rule) add a detail type and nothing else.
const (
	KindROV  = "rov"
	KindASPA = "aspa"
)

// Verdict normalizes a check's state across kinds, so a generic consumer can
// rank checks without knowing each one.
type Verdict string

const (
	VerdictPass                  Verdict = "pass"
	VerdictFail                  Verdict = "fail"
	VerdictInconclusive          Verdict = "inconclusive"
	VerdictNotEvaluated          Verdict = "not_evaluated"
	stateNotEvaluated                    = "NotEvaluated"
	attributionPerCache                  = "per-cache"
	suppliedAbsence                      = "absence"
	suppliedDecidingVRP                  = "deciding_vrp"
	suppliedNoASPASession                = "no_aspa_session"
	hintCodeDefaultProcedure             = "aspa_default_procedure"
	sourceRPKI                           = "rpki"
	maxCoveringListed                    = 64
	pathNoteLeadingLocalASFormat         = "leading AS%d stripped: router's own AS, FRR BMP encoding"
)

// Check is one verdict about a route.
type Check struct {
	// Kind selects the detail type and its JSON key: "rov", "aspa"; later
	// "rule".
	Kind string `json:"kind"`
	// Name identifies the instance: equal to Kind for rov and aspa, later
	// for example "rule:default-not-in-grt".
	Name string `json:"name"`
	// Source is the kind of evidence: "rpki" (RTR caches).
	Source string `json:"source"`
	// State is in the check's own vocabulary (ROV: Valid, Invalid,
	// NotFound; ASPA: Valid, Invalid, Unknown, Unverifiable).
	// "NotEvaluated" means the same for every check.
	State      string      `json:"state"`
	Verdict    Verdict     `json:"verdict"`
	ReasonCode string      `json:"reason_code"` // stable, machine-readable
	Reason     string      `json:"reason"`      // one sentence
	Provenance *Provenance `json:"provenance,omitempty"`
	// Exactly one detail is set, the one Kind selects.
	ROV  *ROVDetail  `json:"rov,omitempty"`
	ASPA *ASPADetail `json:"aspa,omitempty"`
}

// Provenance says which RTR caches supplied the data a check relied on.
type Provenance struct {
	// Attribution is "per-cache": the owner masks of the published VRP
	// index and the ASPA store's per-owner provider sets name the caches
	// holding each record, exactly, mid-sync included.
	Attribution string      `json:"attribution"`
	Caches      []CacheData `json:"caches"`
	// Unattributed is evidence no RTR cache's client put in the stores (a
	// snapshot restore, demo VRPs): no cache can be named for it.
	Unattributed []string `json:"unattributed,omitempty"`
}

// CacheData uses the field names of the planned RP-health summary format,
// with NDJSON v1 units: RFC 3339 timestamps in UTC with trailing zeros
// trimmed, and integer nanoseconds.
type CacheData struct {
	CacheID string `json:"cache_id"`
	Serial  uint32 `json:"serial"`
	// LastSerialChangeAt and DataAgeNs are absent before the cache's
	// first sync.
	LastSerialChangeAt *time.Time `json:"last_serial_change_at,omitempty"`
	DataAgeNs          *int64     `json:"data_age_ns,omitempty"`
	ProtocolVersion    uint8      `json:"rtr_version"`
	// Supplied is what this cache supplied: "deciding_vrp", "aspa:AS1199",
	// "absence" (it holds no covering VRP), "absence:AS64496" (no ASPA for
	// that AS), "no_aspa_session" (its session is below RTR v2).
	Supplied []string `json:"supplied"`
}

// Hint is advice derived from the checks.
type Hint struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// PostureDerivation is the ROV x ASPA matrix row that produced the posture.
type PostureDerivation struct {
	Posture string `json:"posture"`
	// Inputs are the states the matrix was read with, by check name, after
	// substitution.
	Inputs        map[string]string `json:"inputs"`
	Substitutions []Substitution    `json:"substitutions,omitempty"`
	Row           int               `json:"row"`
	Rule          string            `json:"rule"`
}

// Substitution is a state the matrix read as another.
type Substitution struct {
	Check     string `json:"check"`
	State     string `json:"state"`
	CountedAs string `json:"counted_as"`
}

// StoredAnnotation is the annotation the route table holds for the route.
type StoredAnnotation struct {
	ROV        string `json:"rov"`
	ASPA       string `json:"aspa"`
	Posture    string `json:"posture"`
	FailingHop *Hop   `json:"aspa_failing_hop,omitempty"`
}

// ROVDetail is the detail of a rov check.
type ROVDetail struct {
	OriginASN uint32 `json:"origin_asn"`
	// OriginSource is where the origin came from: as_path, none_as_set,
	// local_as, local_confed_id, confed_id, confed_member, or substituted
	// (a private origin from the path, validated as ValidatedOriginASN per
	// the peer groups' private-origin-as and private-origin-mode).
	OriginSource string `json:"origin_source"`
	// ValidatedOriginASN is the AS VRPs were matched against when the
	// origin was substituted; omitted otherwise. The check's reason says
	// why.
	ValidatedOriginASN uint32 `json:"validated_origin_asn,omitempty"`
	PrefixLength       int    `json:"prefix_length"`
	// Covering lists the covering VRPs, shortest prefix first, at most 64;
	// CoveringCount is the full number.
	Covering      []VRPOutcome `json:"covering_vrps"`
	CoveringCount int          `json:"covering_count"`
	Deciding      *VRPOutcome  `json:"deciding_vrp,omitempty"`
}

// VRPOutcome is one covering VRP and how it relates to the route.
type VRPOutcome struct {
	Prefix    string `json:"prefix"`
	ASN       uint32 `json:"asn"`
	MaxLength uint8  `json:"max_length"`
	// Match is matched, as_mismatch (another AS, AS0 included) or
	// max_length_exceeded (the route's AS, maxLength shorter than it).
	Match    string   `json:"match"`
	Deciding bool     `json:"deciding,omitempty"`
	Caches   []string `json:"caches"` // cache_ids holding this VRP
}

// ASPADetail is the detail of an aspa check.
type ASPADetail struct {
	Procedure       string          `json:"procedure,omitempty"` // upstream | downstream; absent when ASPA did not run
	ProcedureSource ProcedureSource `json:"procedure_source"`
	NeighborCheck   NeighborCheck   `json:"neighbor_check"`
	// ReceivedPath is the AS_PATH as the router reported it over BMP.
	ReceivedPath []uint32 `json:"as_path_received"`
	// VerifiedPath is the path ASPA verified (validation.VerificationPath),
	// neighbor first, prepends as received; N counts it collapsed.
	VerifiedPath []uint32 `json:"as_path_verified"`
	PathNotes    []string `json:"path_notes,omitempty"`
	N            int      `json:"n"`
	Hops         []Hop    `json:"hops"`
	Ramps        *Ramps   `json:"ramps,omitempty"` // absent when no walk ran
	FailingHop   *Hop     `json:"failing_hop,omitempty"`
	// Gaps are the customer ASes whose missing ASPA left a hop at NoASPA.
	Gaps []Gap `json:"aspa_gaps,omitempty"`
}

// ProcedureSource says where the ASPA procedure came from.
type ProcedureSource struct {
	// Kind is config-address, config-asn, peer-group, bgp-role or default.
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// NeighborCheck is the neighbor-AS check (draft §5.4/§5.5 step 2).
type NeighborCheck struct {
	Applied bool   `json:"applied"`
	Passed  bool   `json:"passed,omitempty"`
	Reason  string `json:"reason"`
}

// Hop is one customer->provider check of the verified path.
type Hop struct {
	Ramp          string `json:"ramp,omitempty"` // up | down
	CustomerASN   uint32 `json:"customer_asn"`
	ProviderASN   uint32 `json:"provider_asn"`
	Authorization string `json:"authorization,omitempty"` // Authorized | NotAuthorized | NoASPA
	// Providers is the customer's provider set, for NotAuthorized.
	Providers []uint32 `json:"customer_providers,omitempty"`
	// Caches are the caches holding the customer's ASPA record.
	Caches []string `json:"caches,omitempty"`
}

// Ramps are the ramp lengths of the draft's §5.3 and the test they decided.
type Ramps struct {
	MaxUp   int    `json:"max_up_ramp"`
	MinUp   int    `json:"min_up_ramp"`
	MaxDown *int   `json:"max_down_ramp,omitempty"` // downstream only
	MinDown *int   `json:"min_down_ramp,omitempty"`
	Test    string `json:"test"`
}

// Gap is a customer AS without an ASPA object that left hops unverified.
type Gap struct {
	CustomerASN uint32 `json:"customer_asn"`
	Hops        int    `json:"hops"`
}
