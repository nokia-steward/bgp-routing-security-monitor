package validation

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

func allASPAValidations(t *testing.T) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var n float64
	for _, mf := range mfs {
		if mf.GetName() == "raven_aspa_validations_total" {
			for _, m := range mf.GetMetric() {
				n += m.GetCounter().GetValue()
			}
		}
	}
	return n
}

// Trace gives validation's own results, with the verified path, the ROV
// covering list and its owner masks from one index, and counts nothing in
// raven_aspa_validations_total.
func TestEngineTrace(t *testing.T) {
	e := leadingASEngine(t, nil)
	vrp := types.VRP{Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASN: locO, MaxLength: 24}
	e.vrpStore.AddVRP(vrp)
	e.vrpStore.RebuildIndex()
	r := adjRIBInRoute(types.AdjRIBInPre, locN, locL, locN, locO)
	e.ValidateRoute(r)

	before := allASPAValidations(t)
	tr := e.Trace(r)
	if after := allASPAValidations(t); after != before {
		t.Errorf("Trace counted %v ASPA validations, want none", after-before)
	}
	if tr.ROV.State != r.ROV.State || tr.ROV.Code != r.ROV.Code || tr.ROV.Reason != r.ROV.Reason || tr.ASPA.State != r.ASPA.State || !slices.Equal(tr.ASPA.HopDetails, r.ASPA.HopDetails) ||
		tr.Posture.Posture != r.SecurityPosture || !tr.ROVRun || !tr.ASPARun {
		t.Errorf("trace ROV %+v ASPA %+v posture %s, stored ROV %+v ASPA %+v posture %s",
			tr.ROV, tr.ASPA, tr.Posture.Posture, r.ROV, r.ASPA, r.SecurityPosture)
	}
	if !slices.Equal(tr.Verified.ASPath, []uint32{locN, locO}) || !slices.Equal(r.ASPath, []uint32{locL, locN, locO}) {
		t.Errorf("verified %v (route keeps %v)", tr.Verified.ASPath, r.ASPath)
	}
	if !slices.Equal(tr.Covering, []types.VRP{vrp}) || len(tr.CoveringOwners) != 1 || !tr.ROVExplanation.HasDeciding {
		t.Errorf("covering %v owners %v explanation %+v", tr.Covering, tr.CoveringOwners, tr.ROVExplanation)
	}
	if tr.ASPADefault != "upstream" || tr.ASPATrace.N != 2 || tr.ASPATrace.UpHops != 1 {
		t.Errorf("default %q trace %+v", tr.ASPADefault, tr.ASPATrace)
	}

	e.SetROVEnabled(false)
	e.SetASPAUnavailable(ASPAReasonDisabled)
	tr = e.Trace(r)
	// Both off: posture not-evaluated (row 8). ASPA is read as Unknown;
	// ROV is not read as NotFound, since there is no leak to show.
	if tr.ROVRun || tr.ASPARun || tr.ROV.State != types.ROVNotEvaluated || tr.ASPA.State != types.ASPANotEvaluated ||
		tr.Posture.ROVSubstituted || !tr.Posture.ASPASubstituted ||
		tr.Posture.Posture != types.PostureNotEvaluated || tr.Posture.Row != 8 {
		t.Errorf("all off: %+v", tr)
	}
}
