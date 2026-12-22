package whatif

import (
	"context"
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// "No ASPA coverage" depends on the ASPA state only, not on whether ROV ran.
func TestASPAEnforceNoCoverageCount(t *testing.T) {
	for _, tc := range []struct {
		name string
		rov  types.ROVState
		aspa types.ASPAState
		want int
	}{
		{"rov off, aspa unknown", types.ROVNotEvaluated, types.ASPAUnknown, 1},
		{"rov off, aspa off", types.ROVNotEvaluated, types.ASPANotEvaluated, 1},
		{"rov off, aspa valid", types.ROVNotEvaluated, types.ASPAValid, 0},
		{"rov not found, aspa unknown", types.ROVNotFound, types.ASPAUnknown, 1},
		{"rov not found, aspa valid", types.ROVNotFound, types.ASPAValid, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := routetable.New()
			table.Insert(&types.Route{
				Router: netip.MustParseAddr("192.0.2.1"), PeerAddr: netip.MustParseAddr("192.0.2.9"), PeerASN: 64501,
				Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASPath: []uint32{64501, 64502}, RIBType: types.AdjRIBInPre,
				ROV: types.ROVResult{State: tc.rov}, ASPA: types.ASPAResult{State: tc.aspa},
				SecurityPosture: types.ComputePosture(tc.rov, tc.aspa),
			})
			res, err := NewSimulator(table).SimulateASPAEnforce(context.Background(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if int(res.UnverifiableRoutes) != tc.want {
				t.Errorf("posture %s: routes with no ASPA coverage = %d, want %d",
					types.ComputePosture(tc.rov, tc.aspa), res.UnverifiableRoutes, tc.want)
			}
		})
	}
}
