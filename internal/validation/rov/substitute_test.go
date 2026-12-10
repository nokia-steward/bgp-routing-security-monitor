package rov

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// A customer originating the operator's prefix (ROA for AS3215) from a
// private AS.
func substituteStore() *Annotator {
	s := store.NewVRPStore()
	s.ReplaceAll([]types.VRP{
		{Prefix: netip.MustParsePrefix("198.51.100.0/22"), ASN: 3215, MaxLength: 24},
	}, 1, 1)
	return NewAnnotator(s)
}

var dia = Substitution{AS: 3215, Group: "dia-customers"}

func TestSubstitutePrivateOrigin(t *testing.T) {
	a := substituteStore()
	r := &types.Route{Prefix: netip.MustParsePrefix("198.51.100.0/24"), ASPath: []uint32{3215, 64512}}

	if res := a.Validate(r); res.State != types.ROVInvalid || res.ValidatedOrigin != 0 {
		t.Errorf("without substitution: %s (validated as %d), want Invalid", res.State, res.ValidatedOrigin)
	}
	res := a.ValidateAs(r, dia)
	if res.State != types.ROVValid || res.ValidatedOrigin != 3215 {
		t.Errorf("with substitution: %s (validated as %d), want Valid as 3215", res.State, res.ValidatedOrigin)
	}
	if want := "origin AS64512 is private; validated as AS3215 per peer group dia-customers"; !strings.HasSuffix(res.Reason, want) {
		t.Errorf("reason %q, want it to end %q", res.Reason, want)
	}
	if asn, _ := r.OriginAS(); asn != 64512 {
		t.Errorf("OriginAS = %d, want the raw 64512", asn)
	}

	ex := a.ExplainAs(r, dia)
	if len(ex.Matched) != 1 || len(ex.UnmatchedAS) != 0 || ex.Code != types.ROVReasonValid {
		t.Errorf("ExplainAs: %+v, want the VRP matched", ex)
	}
	// Too long for the ROA: still compared as 3215, so invalid_length.
	long := &types.Route{Prefix: netip.MustParsePrefix("198.51.100.0/25"), ASPath: []uint32{64512}}
	if res := a.ValidateAs(long, dia); res.Code != types.ROVReasonInvalidLength {
		t.Errorf("/25: %s, want invalid_length", res.Code)
	}
}

func TestSubstituteNotApplied(t *testing.T) {
	a := substituteStore()
	for _, tc := range []struct {
		name string
		r    *types.Route
	}{
		{"public origin", &types.Route{Prefix: netip.MustParsePrefix("198.51.100.0/24"), ASPath: []uint32{3215, 64496}}},
		{"empty path, private local AS", &types.Route{Prefix: netip.MustParsePrefix("198.51.100.0/24"), LocalASN: 64512}},
		{"AS_SET origin", &types.Route{Prefix: netip.MustParsePrefix("198.51.100.0/24"), ASPath: []uint32{3215, 64512},
			ASPathRaw: []types.ASSegment{{Type: types.ASSegmentSequence, ASNs: []uint32{3215}}, {Type: types.ASSegmentSet, ASNs: []uint32{64512}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, want := a.ValidateAs(tc.r, dia), a.Validate(tc.r); got.State != want.State || got.Reason != want.Reason || got.ValidatedOrigin != 0 {
				t.Errorf("ValidateAs = %s %q (as %d), want Validate's %s %q", got.State, got.Reason, got.ValidatedOrigin, want.State, want.Reason)
			}
		})
	}
	// The zero Substitution changes nothing, private origin or not.
	r := &types.Route{Prefix: netip.MustParsePrefix("198.51.100.0/24"), ASPath: []uint32{64512}}
	if got, want := a.ValidateAs(r, Substitution{}), a.Validate(r); got.State != want.State || got.Reason != want.Reason {
		t.Errorf("zero Substitution: %s %q, want %s %q", got.State, got.Reason, want.State, want.Reason)
	}
}

func TestSubstituteNotFound(t *testing.T) {
	a := substituteStore()
	r := &types.Route{Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASPath: []uint32{64512}}
	res := a.ValidateAs(r, dia)
	if res.State != types.ROVNotFound || !strings.Contains(res.Reason, "no covering VRPs found; origin AS64512 is private") {
		t.Errorf("%s %q, want NotFound naming the substitution", res.State, res.Reason)
	}
}
