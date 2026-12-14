package audit

import (
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// A route not validated yet counts as pending, not unverified; ROV off
// counts as not-evaluated; both are printed, in the canonical order.
func TestAnalyzePendingAndNotEvaluated(t *testing.T) {
	unvalidated := makeRoute("10.0.0.1", "192.0.2.1", 65001, "5.0.0.0/24", []uint32{65001}, types.ROVNotEvaluated, types.ASPANotEvaluated)
	unvalidated.SecurityPosture = ""
	routes := []*types.Route{
		unvalidated,
		makeRoute("10.0.0.1", "192.0.2.1", 65001, "6.0.0.0/24", []uint32{65001}, types.ROVNotEvaluated, types.ASPAUnknown),
		makeRoute("10.0.0.1", "192.0.2.1", 65001, "7.0.0.0/24", []uint32{65001}, types.ROVNotFound, types.ASPAUnknown),
	}
	report := Analyze("192.0.2.1", types.AdjRIBInPre, routes, nil, nil)
	for posture, want := range map[string]int{"pending": 1, "not-evaluated": 1, "unverified": 1} {
		if got := report.PostureSummary[posture]; got != want {
			t.Errorf("%s: got %d, want %d", posture, got, want)
		}
	}
	for name, out := range map[string]string{"table": FormatTable(report), "markdown": FormatMarkdown(report)} {
		u, n, p := strings.Index(out, "unverified"), strings.Index(out, "not-evaluated"), strings.Index(out, "pending")
		if u < 0 || n < 0 || p < 0 || u >= n || n >= p {
			t.Errorf("%s: unverified/not-evaluated/pending at %d/%d/%d, want all listed in that order:\n%s", name, u, n, p, out)
		}
	}
}

// An offender's posture is the worst of its routes, in either order.
func TestAnalyzeOffenderWorstPosture(t *testing.T) {
	suspect := makeRoute("10.0.0.1", "192.0.2.1", 65001, "20.0.0.0/24", []uint32{65001, 65200}, types.ROVNotFound, types.ASPAInvalid)
	invalid := makeRoute("10.0.0.1", "192.0.2.1", 65001, "21.0.0.0/24", []uint32{65200}, types.ROVInvalid, types.ASPAUnknown)
	for _, routes := range [][]*types.Route{{suspect, invalid}, {invalid, suspect}} {
		report := Analyze("192.0.2.1", types.AdjRIBInPre, routes, nil, nil)
		if len(report.TopOffenders) != 1 || report.TopOffenders[0].Posture != "origin-invalid" {
			t.Errorf("offenders %+v, want AS65200 origin-invalid", report.TopOffenders)
		}
	}
}

// Coverage agrees with the posture summary: a route ROV did not check
// (not-evaluated, pending) is not ROV-covered, and one ASPA did not check
// (ASPA NotEvaluated) is not ASPA-covered, report-wide and per peer.
func TestAnalyzeCoverageExcludesNotEvaluated(t *testing.T) {
	unvalidated := makeRoute("10.0.0.1", "192.0.2.1", 65001, "5.0.0.0/24", []uint32{65001}, types.ROVNotEvaluated, types.ASPANotEvaluated)
	unvalidated.SecurityPosture = ""
	routes := []*types.Route{
		makeRoute("10.0.0.1", "192.0.2.1", 65001, "1.0.0.0/24", []uint32{65001}, types.ROVValid, types.ASPAValid),
		makeRoute("10.0.0.1", "192.0.2.1", 65001, "2.0.0.0/24", []uint32{65001}, types.ROVNotEvaluated, types.ASPAValid), // ROV off
		makeRoute("10.0.0.1", "192.0.2.1", 65001, "3.0.0.0/24", []uint32{65001}, types.ROVValid, types.ASPANotEvaluated), // ASPA off
		unvalidated,
	}
	report := Analyze("192.0.2.1", types.AdjRIBInPre, routes, nil, nil)
	// ROV covers routes 1 and 3; ASPA covers routes 1 and 2.
	if report.ROVCoverage != 0.5 || report.ASPACoverage != 0.5 {
		t.Errorf("coverage ROV %v ASPA %v, want 0.5 and 0.5", report.ROVCoverage, report.ASPACoverage)
	}
	if len(report.Peers) != 1 || report.Peers[0].ROVCoverage != 0.5 || report.Peers[0].ASPACoverage != 0.5 {
		t.Errorf("peer coverage %+v, want 0.5 and 0.5", report.Peers)
	}
	// The ROV-uncovered routes are exactly the summary's not-evaluated and
	// pending ones.
	if n := report.PostureSummary["not-evaluated"] + report.PostureSummary["pending"]; n != 2 {
		t.Errorf("not-evaluated + pending = %d, want 2", n)
	}
}

// hasRec reports whether a recommendation contains sub.
func hasRec(recs []string, sub string) bool {
	for _, r := range recs {
		if strings.Contains(r, sub) {
			return true
		}
	}
	return false
}

// ROV switched off by config does not make the audit recommend an RTR cache:
// it says ROV is off for those routes instead. ASPA switched off likewise.
// Routes ROV checked and found uncovered still do.
func TestRecommendationsROVOff(t *testing.T) {
	off := func(prefix string) *types.Route {
		return makeRoute("10.0.0.1", "192.0.2.1", 65001, prefix, []uint32{65001}, types.ROVNotEvaluated, types.ASPANotEvaluated)
	}
	report := Analyze("192.0.2.1", types.AdjRIBInPre, []*types.Route{off("1.0.0.0/24"), off("2.0.0.0/24")}, nil, nil)
	for _, bad := range []string{"RTR", "No ROV coverage", "ROV coverage is low", "No ASPA coverage", "ASPA coverage is low", "not validated yet"} {
		if hasRec(report.Recommendations, bad) {
			t.Errorf("ROV and ASPA off: recommends %q: %v", bad, report.Recommendations)
		}
	}
	for _, want := range []string{"ROV is off for 2 route(s) by config", "ASPA is off for 2 route(s) by config", "healthy"} {
		if !hasRec(report.Recommendations, want) {
			t.Errorf("ROV and ASPA off: no %q: %v", want, report.Recommendations)
		}
	}

	// ROV off for one route, checked and uncovered for another: the RTR
	// recommendation is back, from the route ROV checked.
	nf := makeRoute("10.0.0.1", "192.0.2.1", 65001, "3.0.0.0/24", []uint32{65001}, types.ROVNotFound, types.ASPAUnknown)
	report = Analyze("192.0.2.1", types.AdjRIBInPre, []*types.Route{off("1.0.0.0/24"), nf}, nil, nil)
	if !hasRec(report.Recommendations, "No ROV coverage detected") || !hasRec(report.Recommendations, "ROV is off for 1 route(s)") {
		t.Errorf("one off, one NotFound: %v", report.Recommendations)
	}

	// Low coverage is of the routes ROV checked: one Valid of two checked is
	// 50%, not low, however many routes have ROV off.
	valid := makeRoute("10.0.0.1", "192.0.2.1", 65001, "4.0.0.0/24", []uint32{65001}, types.ROVValid, types.ASPAUnknown)
	report = Analyze("192.0.2.1", types.AdjRIBInPre,
		[]*types.Route{off("1.0.0.0/24"), off("2.0.0.0/24"), off("5.0.0.0/24"), nf, valid}, nil, nil)
	if hasRec(report.Recommendations, "ROV coverage is low") {
		t.Errorf("ROV off counted in low coverage: %v", report.Recommendations)
	}
}

// Routes not validated yet (before the first RTR sync, say) make no RTR
// recommendation and do not look healthy: the audit says they are pending.
func TestRecommendationsPendingOnly(t *testing.T) {
	var routes []*types.Route
	for _, p := range []string{"1.0.0.0/24", "2.0.0.0/24", "3.0.0.0/24"} {
		r := makeRoute("10.0.0.1", "192.0.2.1", 65001, p, []uint32{65001}, types.ROVNotEvaluated, types.ASPANotEvaluated)
		r.SecurityPosture = ""
		routes = append(routes, r)
	}
	report := Analyze("192.0.2.1", types.AdjRIBInPre, routes, nil, nil)
	if len(report.Recommendations) != 1 || !strings.Contains(report.Recommendations[0], "3 route(s) not validated yet") {
		t.Errorf("pending only: %v, want just the not-validated-yet line", report.Recommendations)
	}
}
