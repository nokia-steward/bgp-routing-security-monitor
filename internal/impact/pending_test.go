package impact

import (
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// A route not validated yet is in the posture dimension as pending, a value
// of the schema's enum, not as an empty string.
func TestTransitionFromPending(t *testing.T) {
	old := &types.Route{}
	upd := &types.Route{ROV: types.ROVResult{State: types.ROVNotFound}, ASPA: types.ASPAResult{State: types.ASPAUnknown},
		SecurityPosture: types.PostureUnverified}
	var got *transKey
	for _, k := range transitionsOf(old, upd) {
		if k.dim == DimensionPosture {
			got = &k
		}
	}
	if got == nil || got.from != "pending" || got.to != "unverified" {
		t.Errorf("posture transition %+v, want pending -> unverified", got)
	}
}
