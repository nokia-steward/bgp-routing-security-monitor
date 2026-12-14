package audit

import (
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/peergroup"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// With profiles, the "off by config" lines say what switched ROV or ASPA
// off: validation.* or a named peer group, with counts; without, they say
// it was one or the other.
func TestRecommendationsNameOffGroups(t *testing.T) {
	off := func(prefix string) *types.Route {
		return makeRoute("10.0.0.1", "192.0.2.1", 65001, prefix, []uint32{65001}, types.ROVNotEvaluated, types.ASPANotEvaluated)
	}
	routes := []*types.Route{off("1.0.0.0/24"), off("2.0.0.0/24"), off("3.0.0.0/24")}
	byGroup := map[string]peergroup.Profile{
		"1.0.0.0/24": {Groups: []string{"mobile-no-rov"}, ROV: peergroup.Switch{Set: true, Group: "mobile-no-rov"},
			ASPA: peergroup.Switch{Set: true, Group: "mobile-no-rov"}},
		"2.0.0.0/24": {Groups: []string{"mobile-no-rov"}, ROV: peergroup.Switch{Set: true, Group: "mobile-no-rov"}},
		// 3.0.0.0/24: no group; validation.rov and validation.aspa off.
	}
	profileOf := func(r *types.Route) peergroup.Profile { return byGroup[r.Prefix.String()] }

	report := Analyze("192.0.2.1", types.AdjRIBInPre, routes, nil, profileOf)
	for _, want := range []string{
		"ROV is off for 3 route(s) by config (validation.rov: 1; peer group mobile-no-rov: 2)",
		"ASPA is off for 3 route(s) by config (validation.aspa: 2; peer group mobile-no-rov: 1)",
	} {
		if !hasRec(report.Recommendations, want) {
			t.Errorf("no %q: %v", want, report.Recommendations)
		}
	}

	report = Analyze("192.0.2.1", types.AdjRIBInPre, routes, nil, nil)
	if !hasRec(report.Recommendations, "by config (validation.rov or a peer group)") ||
		!hasRec(report.Recommendations, "by config (validation.aspa or a peer group)") {
		t.Errorf("without profiles: %v", report.Recommendations)
	}
}
