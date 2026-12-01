package snapshot

import (
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Snapshot states round-trip, NotEvaluated included, and a state the reader
// does not know reads as NotEvaluated, never as Valid.
func TestSnapshotValidationStatesRoundTrip(t *testing.T) {
	for _, s := range []types.ROVState{types.ROVNotEvaluated, types.ROVValid, types.ROVInvalid, types.ROVNotFound} {
		if got := parseROVState(s.String()); got != s {
			t.Errorf("ROV %s reads back as %s", s, got)
		}
	}
	for _, s := range []types.ASPAState{types.ASPANotEvaluated, types.ASPAValid, types.ASPAInvalid, types.ASPAUnknown, types.ASPAUnverifiable} {
		if got := parseASPAState(s.String()); got != s {
			t.Errorf("ASPA %s reads back as %s", s, got)
		}
	}
	for _, in := range []string{"", "bogus"} {
		if got := parseROVState(in); got != types.ROVNotEvaluated {
			t.Errorf("ROV %q reads as %s, want NotEvaluated", in, got)
		}
		if got := parseASPAState(in); got != types.ASPANotEvaluated {
			t.Errorf("ASPA %q reads as %s, want NotEvaluated", in, got)
		}
	}
}
