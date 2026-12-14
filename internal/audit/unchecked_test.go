package audit

import (
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// A report in which neither ROV nor ASPA checked a route cannot say healthy.
func TestUncheckedRoutesAreNotHealthy(t *testing.T) {
	r := makeRoute("10.0.0.1", "192.0.2.1", 65001, "1.0.0.0/24", []uint32{65001}, types.ROVNotEvaluated, types.ASPANotEvaluated)
	report := Analyze("192.0.2.1", types.AdjRIBInPre, []*types.Route{r}, nil, nil)
	if hasRec(report.Recommendations, "healthy") {
		t.Errorf("ROV and ASPA off: %q", report.Recommendations)
	}
}
