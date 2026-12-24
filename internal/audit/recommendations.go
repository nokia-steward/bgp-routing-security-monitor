package audit

import (
	"fmt"
	"sort"
	"strings"
)

// generateRecommendations applies 7 condition rules to produce actionable
// advice, then adds informational lines for routes ROV or ASPA did not check.
//
// The coverage rules (1, 2, 4, 5) look only at routes ROV or ASPA checked
// (r.checks): a route with ROV or ASPA switched off by config, or one not
// validated yet (pending, e.g. before the first RTR sync), says nothing
// about RTR, so it never makes RAVEN recommend a cache.
func generateRecommendations(r *RouterAuditReport) []string {
	var recs []string
	c := r.checks

	// Rule 1: ROV checked routes and covered none of them.
	if c.rovNotFound > 0 && c.rovCovered == 0 {
		recs = append(recs, "No ROV coverage detected — connect to an RPKI validator cache (RTR) to enable Route Origin Validation.")
	}

	// Rule 2: ROV covers some of the routes it checked, but below 50%.
	if checked := c.rovCovered + c.rovNotFound; c.rovCovered > 0 && float64(c.rovCovered) < 0.5*float64(checked) {
		recs = append(recs, fmt.Sprintf(
			"ROV coverage is low (%.0f%% of the routes ROV checked) — consider adding more RPKI validator caches to improve coverage.",
			100*float64(c.rovCovered)/float64(checked),
		))
	}

	// Rule 3: Origin-invalid routes are present.
	if n := r.PostureSummary["origin-invalid"]; n > 0 {
		recs = append(recs, fmt.Sprintf(
			"%d origin-invalid route(s) detected — consider deploying a reject-invalid ROV policy to drop these.",
			n,
		))
	}

	// Rule 4: ASPA checked routes and found records for none of them.
	if c.aspaUnknown > 0 && c.aspaCovered == 0 {
		recs = append(recs, "No ASPA coverage detected — enable an RTR v2 cache to start AS Path Validation.")
	}

	// Rule 5: ASPA covers some of the routes it checked, but below 30%.
	if checked := c.aspaCovered + c.aspaUnknown; c.aspaCovered > 0 && float64(c.aspaCovered) < 0.3*float64(checked) {
		recs = append(recs, fmt.Sprintf(
			"ASPA coverage is low (%.0f%% of the routes ASPA checked) — encourage BGP neighbors to publish ASPA records to improve path validation.",
			100*float64(c.aspaCovered)/float64(checked),
		))
	}

	// Rule 6: Path-suspect routes are present.
	if n := r.PostureSummary["path-suspect"]; n > 0 {
		recs = append(recs, fmt.Sprintf(
			"%d path-suspect route(s) indicate likely route leaks — consider enforcing ASPA validation to reject these.",
			n,
		))
	}

	// Rule 7: Three or more persistent offender ASNs.
	if len(r.TopOffenders) >= 3 {
		recs = append(recs, fmt.Sprintf(
			"%d persistent offender ASN(s) identified (AS%d, AS%d, AS%d ...) — review prefix/origin filtering for these peers.",
			len(r.TopOffenders),
			r.TopOffenders[0].OriginASN,
			r.TopOffenders[1].OriginASN,
			r.TopOffenders[2].OriginASN,
		))
	}

	// Only routes that ROV or ASPA checked can look healthy.
	if checked := c.rovCovered + c.rovNotFound + c.aspaCovered + c.aspaUnknown; len(recs) == 0 && checked > 0 {
		recs = append(recs, "No issues found — routing security posture looks healthy.")
	}

	// Informational: routes ROV or ASPA did not check, which the coverage
	// rules leave out.
	if c.rovOff > 0 {
		recs = append(recs, fmt.Sprintf(
			"ROV is off for %d route(s) by config (%s): they are not-evaluated, not uncovered, and not counted in ROV coverage.",
			c.rovOff, offSources(c.rovOffBy, "validation.rov")))
	}
	if c.aspaOff > 0 {
		recs = append(recs, fmt.Sprintf(
			"ASPA is off for %d route(s) by config (%s): they are not counted in ASPA coverage.",
			c.aspaOff, offSources(c.aspaOffBy, "validation.aspa")))
	}
	if c.pending > 0 {
		recs = append(recs, fmt.Sprintf(
			"%d route(s) not validated yet (pending, e.g. before the first RTR sync): run the audit again once they are.",
			c.pending))
	}

	return recs
}

// offSources says what switched a check off: global (validation.rov or
// validation.aspa) and each peer group, with their route counts, or, with
// no split known (by nil), "<global> or a peer group".
func offSources(by map[string]int, global string) string {
	if by == nil {
		return global + " or a peer group"
	}
	var parts []string
	if n := by[""]; n > 0 {
		parts = append(parts, fmt.Sprintf("%s: %d", global, n))
	}
	groups := make([]string, 0, len(by))
	for g := range by {
		if g != "" {
			groups = append(groups, g)
		}
	}
	sort.Strings(groups)
	for _, g := range groups {
		parts = append(parts, fmt.Sprintf("peer group %s: %d", g, by[g]))
	}
	return strings.Join(parts, "; ")
}
