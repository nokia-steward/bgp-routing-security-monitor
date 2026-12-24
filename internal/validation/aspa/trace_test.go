package aspa

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

func traceRoute(peerASN uint32, segs ...types.ASSegment) *types.Route {
	r := &types.Route{PeerAddr: netip.MustParseAddr("192.0.2.1"), PeerASN: peerASN, ASPathRaw: segs}
	for _, s := range segs {
		r.ASPath = append(r.ASPath, s.ASNs...)
	}
	return r
}

func seq(a ...uint32) types.ASSegment { return types.ASSegment{Type: types.ASSegmentSequence, ASNs: a} }

// TraceSelection runs validation's own code: its result is
// ValidateSelection's, for every kind of path and both procedures.
func TestTraceSelectionAgreesWithValidation(t *testing.T) {
	s := store.NewASPAStore()
	s.AddProvider(64500, 64501)
	s.AddProvider(64501, 64502)
	s.AddProvider(64503, 64999)
	a := NewAnnotator(s)
	routes := []*types.Route{
		traceRoute(64502, seq(64502, 64501, 64500)),
		traceRoute(64503, seq(64503, 64502, 64501, 64500)),
		traceRoute(64502, seq(64502, 64502, 64501, 64500)), // prepend
		traceRoute(64510, seq(64510, 64500)),
		traceRoute(64511, seq(64510, 64500)), // neighbor-AS mismatch
		traceRoute(64502, seq(64502), types.ASSegment{Type: types.ASSegmentSet, ASNs: []uint32{1, 2}}),
		traceRoute(64502, types.ASSegment{Type: types.ASSegmentConfedSequence, ASNs: []uint32{65001}}, seq(64500)),
		traceRoute(64502),
	}
	for _, proc := range []types.ASPAProcedure{types.ASPAUpstream, types.ASPADownstream} {
		for _, check := range []bool{false, true} {
			sel := Selection{Procedure: proc, Source: types.ASPASourceConfigASN, NeighborCheck: check}
			for _, r := range routes {
				want := a.ValidateSelection(r, sel)
				got, tr := a.TraceSelection(r, sel)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%v %s check=%v: trace result %+v, validation %+v", r.ASPath, proc, check, got, want)
				}
				if tr.Selection != sel {
					t.Errorf("trace selection %+v, want %+v", tr.Selection, sel)
				}
			}
		}
	}
}

// The trace's ramps are the walk's (gap 1): up-ramp hops first, then the
// down-ramp, with the four lengths.
func TestTraceRamps(t *testing.T) {
	s := store.NewASPAStore()
	s.AddProvider(64500, 64501) // O -> M authorized
	s.AddProvider(64502, 64999) // N has a record without M
	a := NewAnnotator(s)
	r := traceRoute(64502, seq(64502, 64501, 64500)) // [N M O]

	res, tr := a.TraceSelection(r, Selection{Procedure: types.ASPAUpstream})
	if !tr.Walked || tr.N != 3 || !slices.Equal(tr.Path, []uint32{64500, 64501, 64502}) || tr.UpHops != 2 ||
		tr.MaxUp != 3 || tr.MinUp != 2 || tr.Downstream || res.State != types.ASPAUnknown {
		t.Errorf("upstream: %s trace %+v", res.State, tr)
	}
	res, tr = a.TraceSelection(r, Selection{Procedure: types.ASPADownstream})
	// Down-ramp from N: N->M NotAuthorized at J=3 (max_down 1, min_down 1).
	if !tr.Downstream || tr.UpHops != 2 || len(res.HopDetails) != 4 || tr.MaxDown != 1 || tr.MinDown != 1 ||
		tr.MaxUp != 3 || tr.MinUp != 2 || res.State != types.ASPAValid {
		t.Errorf("downstream: %s hops %+v trace %+v", res.State, res.HopDetails, tr)
	}
}

// Gap 3: an AS_SET makes the route Unverifiable with a reason naming the
// segment, and the trace says which.
func TestASSetReason(t *testing.T) {
	a := NewAnnotator(store.NewASPAStore())
	r := traceRoute(64502, seq(64502), types.ASSegment{Type: types.ASSegmentSet, ASNs: []uint32{64500, 64501}})
	res, tr := a.TraceSelection(r, Selection{})
	if res.State != types.ASPAUnverifiable || res.Reason != "not ASPA-verified: AS_PATH segment 2 is an AS_SET {64500 64501}" ||
		!slices.Equal(tr.ASSet, []uint32{64500, 64501}) || tr.ASSetIndex != 1 || tr.Walked {
		t.Errorf("%s %q trace %+v", res.State, res.Reason, tr)
	}
}

// Gap 4: the neighbor-AS check is recorded when it runs, and when it fails.
func TestTraceNeighborCheck(t *testing.T) {
	a := NewAnnotator(store.NewASPAStore())
	sel := Selection{NeighborCheck: true}
	_, tr := a.TraceSelection(traceRoute(64502, seq(64502, 64500)), sel)
	if !tr.NeighborCheckApplied || tr.NeighborCheckFailed {
		t.Errorf("passing: %+v", tr)
	}
	res, tr := a.TraceSelection(traceRoute(64503, seq(64502, 64500)), sel)
	if !tr.NeighborCheckApplied || !tr.NeighborCheckFailed || res.State != types.ASPAInvalid {
		t.Errorf("failing: %s %+v", res.State, tr)
	}
	_, tr = a.TraceSelection(traceRoute(64502, seq(64502, 64500)), Selection{})
	if tr.NeighborCheckApplied {
		t.Errorf("not selected: %+v", tr)
	}
}

// Gap 5: the selector keeps the configured default and each entry's role.
func TestSelectorDefaultSettingAndRole(t *testing.T) {
	for _, def := range []string{"upstream", "downstream", "auto", ""} {
		if got := NewSelector(def, nil).DefaultSetting(); got != def {
			t.Errorf("DefaultSetting = %q, want %q", got, def)
		}
	}
	sel := NewSelector("upstream", []config.ASPAPeer{{ASN: 64500, NeighborRole: "provider"}})
	if got := sel.Select(Group{}, types.RoleNone, netip.MustParseAddr("192.0.2.9"), 64500); got.Role != "provider" {
		t.Errorf("role %q, want provider", got.Role)
	}
	if got := sel.Select(Group{}, types.RoleNone, netip.MustParseAddr("192.0.2.9"), 64501); got.Role != "" {
		t.Errorf("default role %q, want empty", got.Role)
	}
	if (*Selector)(nil).DefaultSetting() != "" {
		t.Error("nil selector")
	}
}
