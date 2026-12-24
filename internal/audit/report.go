package audit

import (
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// RouterAuditReport is the top-level result of a security posture audit for one router.
type RouterAuditReport struct {
	RouterID string `json:"router_id"`
	// RIB is the one RIB audited: adj-rib-in-pre unless another was asked for.
	RIB             string            `json:"rib"`
	GeneratedAt     time.Time         `json:"generated_at"`
	TotalRoutes     int               `json:"total_routes"`
	ROVCoverage     float64           `json:"rov_coverage"`    // fraction 0–1
	ASPACoverage    float64           `json:"aspa_coverage"`   // fraction 0–1
	PostureSummary  map[string]int    `json:"posture_summary"` // posture → count
	Peers           []PeerAuditReport `json:"peers"`
	TopOffenders    []OffenderEntry   `json:"top_offenders"`
	Recommendations []string          `json:"recommendations"`

	// checks counts what ROV and ASPA found, for the recommendations.
	checks checkCounts
}

// checkCounts counts a report's routes by what validation did with them.
// A pending route (not validated yet) is counted in pending only.
type checkCounts struct {
	pending int // not validated yet
	// rovCovered (Valid or Invalid) and rovNotFound: ROV checked the route.
	// rovOff: validated with ROV switched off (ROV NotEvaluated).
	rovCovered, rovNotFound, rovOff int
	// aspaCovered (any result but Unknown) and aspaUnknown: ASPA checked
	// the route. aspaOff: validated with ASPA switched off.
	aspaCovered, aspaUnknown, aspaOff int
}

// add counts r.
func (c *checkCounts) add(r *types.Route) {
	if r.SecurityPosture == "" {
		c.pending++
		return
	}
	switch r.ROV.State {
	case types.ROVValid, types.ROVInvalid:
		c.rovCovered++
	case types.ROVNotFound:
		c.rovNotFound++
	default:
		c.rovOff++
	}
	switch r.ASPA.State {
	case types.ASPAUnknown:
		c.aspaUnknown++
	case types.ASPANotEvaluated:
		c.aspaOff++
	default:
		c.aspaCovered++
	}
}

// PeerAuditReport summarises a single BGP peer's contribution to the router's
// route table: one peer on one monitored router (Router, its BMP session
// address), in one instance (PeerDistinguisher, always present, "" for a
// global-instance peer).
type PeerAuditReport struct {
	Router            string `json:"router"`
	PeerAddr          string `json:"peer_addr"`
	PeerDistinguisher string `json:"peer_distinguisher"`
	// VRF is the peer instance's VRF: a configured vrfs name, global for
	// distinguisher 0, or "" when no configured VRF names its RD.
	VRF            string         `json:"vrf"`
	PeerASN        uint32         `json:"peer_asn"`
	TotalRoutes    int            `json:"total_routes"`
	PostureSummary map[string]int `json:"posture_summary"`
	ROVCoverage    float64        `json:"rov_coverage"`
	ASPACoverage   float64        `json:"aspa_coverage"`
}

// OffenderEntry describes an origin ASN contributing origin-invalid or path-suspect routes.
type OffenderEntry struct {
	OriginASN uint32   `json:"origin_asn"`
	Count     int      `json:"count"`
	Posture   string   `json:"posture"`            // worst posture seen for this ASN
	Prefixes  []string `json:"prefixes,omitempty"` // up to 5 example prefixes
}
