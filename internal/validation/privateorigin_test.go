package validation

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/peergroup"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

const testPrivateOriginAS = 64500

// seq is an AS_SEQUENCE segment.
func seq(asns ...uint32) types.ASSegment {
	return types.ASSegment{Type: types.ASSegmentSequence, ASNs: asns}
}

// poRoute is an Adj-RIB-In route from 10.0.0.1 with the given segments,
// its flattened ASPath filled in.
func poRoute(segs ...types.ASSegment) *types.Route {
	r := &types.Route{
		PeerAddr: netip.MustParseAddr("10.0.0.1"), PeerASN: 64496,
		Prefix: netip.MustParsePrefix("192.0.2.0/24"), RIBType: types.AdjRIBInPre, ASPathRaw: segs,
	}
	for _, s := range segs {
		r.ASPath = append(r.ASPath, s.ASNs...)
	}
	return r
}

// validatedAs is the AS ROV checks route as under mode, with
// private-origin-as 64500: its origin when nothing is substituted.
func validatedAs(route *types.Route, mode string) uint32 {
	p := peergroup.Profile{PrivateOriginAS: peergroup.ASN{AS: testPrivateOriginAS, Group: "dia"}}
	if mode != "" {
		p.PrivateOriginMode = peergroup.Mode{Mode: mode, Group: "dia"}
	}
	if s := substitution(route, p); s.AS != 0 {
		return s.AS
	}
	return route.OriginASN()
}

// Antoine's table (#154 review), in both modes, with private-origin-as
// 64500. nearest-public is the default (mode "").
func TestPrivateOriginTable(t *testing.T) {
	for _, tc := range []struct {
		path                 []uint32
		nearest, allPrivate  uint32
		nearestNote, allNote string
	}{
		{[]uint32{64512}, 64500, 64500, "whole path private", "whole path private"},
		{[]uint32{64512, 65001}, 64500, 64500, "whole path private", "whole path private"},
		{[]uint32{64496, 65001}, 64496, 65001, "nearest public AS before private origin AS65001", ""},
		{[]uint32{64496}, 64496, 64496, "", ""},
	} {
		r := poRoute(seq(tc.path...))
		for _, mode := range []string{"", config.PrivateOriginNearestPublic} {
			if got := validatedAs(r, mode); got != tc.nearest {
				t.Errorf("%v nearest-public (mode %q): validated as AS%d, want AS%d", tc.path, mode, got, tc.nearest)
			}
		}
		if got := validatedAs(r, config.PrivateOriginAllPrivate); got != tc.allPrivate {
			t.Errorf("%v all-private: validated as AS%d, want AS%d", tc.path, got, tc.allPrivate)
		}
		p := peergroup.Profile{PrivateOriginAS: peergroup.ASN{AS: testPrivateOriginAS, Group: "dia"}}
		if n := substitution(r, p).Note; !strings.Contains(n, tc.nearestNote) || (tc.nearestNote == "") != (n == "") {
			t.Errorf("%v nearest-public note %q, want it to say %q", tc.path, n, tc.nearestNote)
		}
		p.PrivateOriginMode = peergroup.Mode{Mode: config.PrivateOriginAllPrivate, Group: "edge"}
		if n := substitution(r, p).Note; !strings.Contains(n, tc.allNote) || (tc.allNote == "") != (n == "") {
			t.Errorf("%v all-private note %q, want it to say %q", tc.path, n, tc.allNote)
		}
	}
}

// The edge cases, in both modes.
func TestPrivateOriginEdgeCases(t *testing.T) {
	const local = 64510 // the monitored router's AS, public
	locRIB := func(segs ...types.ASSegment) *types.Route {
		r := poRoute(segs...)
		r.RIBType, r.PeerAddr, r.PeerASN, r.LocalASN = types.LocRIB, netip.Addr{}, local, local
		return r
	}
	ebgpFRR := func(segs ...types.ASSegment) *types.Route {
		r := poRoute(segs...)
		r.LocalASN = local // FRR 10.2 puts the router's AS first on Adj-RIB-In
		return r
	}
	asSet := types.ASSegment{Type: types.ASSegmentSet, ASNs: []uint32{65001, 65002}}
	confed := types.ASSegment{Type: types.ASSegmentConfedSequence, ASNs: []uint32{65010}}
	for _, tc := range []struct {
		name                string
		route               *types.Route
		nearest, allPrivate uint32 // 0: the route keeps its origin
	}{
		// RFC 6811: a final AS_SET makes the origin NONE; nothing to replace.
		{"final AS_SET", poRoute(seq(64496), asSet), 0, 0},
		// An AS_SET before a public AS: what is announced is not one AS.
		{"AS_SET before the private origin", poRoute(seq(64496), asSet, seq(65001)), 0, 0},
		// A final confederation segment: the origin is the router's AS.
		{"final confederation segment", poRoute(seq(65001), confed), 0, 0},
		{"confederation segment before the private origin", poRoute(seq(64496), confed, seq(65001)), 0, 0},
		{"private prepends", poRoute(seq(65001, 65001, 65001)), 64500, 64500},
		{"public and private prepends", poRoute(seq(64496, 64496, 65001, 65001)), 64496, 0},
		{"private between public", poRoute(seq(64497, 65002, 64496, 65001)), 64496, 0},
		{"two segments", poRoute(seq(64496), seq(65001)), 64496, 0},
		{"4-byte private origin", poRoute(seq(4200000001)), 64500, 64500},
		{"4-byte private path", poRoute(seq(4200000005, 4200000001)), 64500, 64500},
		{"public before 4-byte private", poRoute(seq(64496, 4200000001)), 64496, 0},
		// Reserved ASNs are not private: the walk stops at them.
		{"AS_TRANS before private", poRoute(seq(23456, 65001)), 23456, 0},
		{"65535 before private", poRoute(seq(65535, 65001)), 65535, 0},
		{"public origin", poRoute(seq(65001, 64496)), 0, 0},
		{"reserved origin 65535", poRoute(seq(65535)), 0, 0},
		{"empty path", poRoute(), 0, 0},
		// Loc-RIB: leading copies of the router's own AS are not part of
		// the path received (VerificationPath removes them).
		{"Loc-RIB, own AS first", locRIB(seq(local, 65001)), 64500, 64500},
		{"Loc-RIB, own AS prepended", locRIB(seq(local, local, 65001)), 64500, 64500},
		{"Loc-RIB, own AS then public", locRIB(seq(local, 64496, 65001)), 64496, 0},
		{"Loc-RIB, locally originated", locRIB(seq(local)), 0, 0},
		// Adj-RIB-In from an eBGP peer, FRR's leading own AS removed.
		{"eBGP, own AS first", ebgpFRR(seq(local, 65001)), 64500, 64500},
	} {
		for _, m := range []struct {
			mode string
			want uint32
		}{{config.PrivateOriginNearestPublic, tc.nearest}, {config.PrivateOriginAllPrivate, tc.allPrivate}} {
			want := m.want
			if want == 0 {
				want = tc.route.OriginASN()
			}
			if got := validatedAs(tc.route, m.mode); got != want {
				t.Errorf("%s, %s: validated as AS%d, want AS%d", tc.name, m.mode, got, want)
			}
		}
	}
}

// privateOriginEngine is an engine with VRP 192.0.2.0/24 AS64500 and one
// peer group, dia, for 10.0.0.0/24 with private-origin-as 64500 and mode.
func privateOriginEngine(t *testing.T, mode string) (*Engine, *peergroup.Matcher) {
	t.Helper()
	e, vrps, _ := rovOffEngine(t)
	e.SetROVEnabled(true)
	vrps.AddVRP(types.VRP{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: testPrivateOriginAS, MaxLength: 24})
	vrps.RebuildIndex()
	m, err := peergroup.New([]config.PeerGroupConfig{{Name: "dia", Match: inLeakPeer,
		PrivateOriginAS: testPrivateOriginAS, PrivateOriginMode: mode}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.SetPeerGroups(m)
	return e, m
}

// The point of nearest-public (Antoine's item 3): AS64496 originating in
// our space behind a private AS is checked as AS64496, Invalid, not hidden
// as our own AS; a whole private path is checked as our AS, Valid. The
// reasons say what was done.
func TestPrivateOriginROV(t *testing.T) {
	e, _ := privateOriginEngine(t, "")
	mixed := poRoute(seq(64496, 65001))
	e.ValidateRoute(mixed)
	if mixed.ROV.State != types.ROVInvalid || mixed.ROV.ValidatedOrigin != 64496 ||
		!strings.Contains(mixed.ROV.Reason, "origin AS64496 not authorized") ||
		!strings.HasSuffix(mixed.ROV.Reason, "validated as AS64496: nearest public AS before private origin AS65001 "+
			"(private-origin-mode nearest-public, the default; private-origin-as from group dia)") {
		t.Errorf("[64496 65001]: %+v, want Invalid as AS64496", mixed.ROV)
	}
	private := poRoute(seq(64512, 65001))
	e.ValidateRoute(private)
	if private.ROV.State != types.ROVValid || private.ROV.ValidatedOrigin != 64500 ||
		!strings.HasSuffix(private.ROV.Reason, "validated as AS64500 (private-origin-as, group dia): whole path private, "+
			"origin AS65001 (private-origin-mode nearest-public, the default)") {
		t.Errorf("[64512 65001]: %+v, want Valid as AS64500", private.ROV)
	}
	public := poRoute(seq(64496))
	e.ValidateRoute(public)
	if public.ROV.ValidatedOrigin != 0 || public.ROV.State != types.ROVInvalid {
		t.Errorf("[64496]: %+v, want Invalid, no substitution", public.ROV)
	}

	// all-private: the mixed path is validated as it is, private origin.
	a, _ := privateOriginEngine(t, config.PrivateOriginAllPrivate)
	mixed = poRoute(seq(64496, 65001))
	a.ValidateRoute(mixed)
	if mixed.ROV.ValidatedOrigin != 0 || !strings.Contains(mixed.ROV.Reason, "origin AS65001 not authorized") {
		t.Errorf("all-private [64496 65001]: %+v, want AS65001 as it is", mixed.ROV)
	}
	private = poRoute(seq(64512, 65001))
	a.ValidateRoute(private)
	if private.ROV.ValidatedOrigin != 64500 || !strings.Contains(private.ROV.Reason, "private-origin-mode all-private, group dia") {
		t.Errorf("all-private [64512 65001]: %+v, want AS64500", private.ROV)
	}

	// A NotFound reason says it too.
	nf := poRoute(seq(65001))
	nf.Prefix = netip.MustParsePrefix("198.51.100.0/24")
	e.ValidateRoute(nf)
	if nf.ROV.State != types.ROVNotFound || nf.ROV.ValidatedOrigin != 64500 ||
		!strings.HasPrefix(nf.ROV.Reason, "no covering VRPs found; validated as AS64500") {
		t.Errorf("NotFound: %+v", nf.ROV)
	}

	// A peer in no group is validated as its origin.
	o := poRoute(seq(64512, 65001))
	o.PeerAddr = netip.MustParseAddr("10.9.9.9")
	e.ValidateRoute(o)
	if o.ROV.ValidatedOrigin != 0 || o.ROV.State != types.ROVInvalid {
		t.Errorf("outside the group: %+v, want Invalid as AS65001", o.ROV)
	}
}

// The substitution agrees across ingest, the API's VRP trace, explain's
// trace, snapshot restore and revalidation: each re-derives ROV.
func TestPrivateOriginAgrees(t *testing.T) {
	e, _ := privateOriginEngine(t, "")
	newRoute := func() *types.Route { return poRoute(seq(64512, 65001)) }
	r := newRoute()
	e.ValidateRoute(r)
	if r.ROV.State != types.ROVValid || r.ROV.ValidatedOrigin != 64500 {
		t.Fatalf("ingest: %+v", r.ROV)
	}
	if ex, ok := e.ExplainROV(r); !ok || len(ex.Matched) != 1 {
		t.Errorf("ExplainROV: %+v %v, want the VRP matched", ex, ok)
	}
	if tr := e.Trace(r); tr.ROV.State != r.ROV.State || tr.ROV.ValidatedOrigin != 64500 || tr.ROV.Reason != r.ROV.Reason ||
		len(tr.ROVExplanation.Matched) != 1 {
		t.Errorf("Trace: %+v, want the ingest result", tr.ROV)
	}
	restored := newRoute()
	restored.ROV = types.ROVResult{State: types.ROVValid}
	if !e.RestoreROVReason(restored) || restored.ROV.ValidatedOrigin != 64500 || restored.ROV.Reason != r.ROV.Reason {
		t.Errorf("restore: %+v", restored.ROV)
	}
	e.table.Insert(r)
	if rv := revalidateAll(e); rv.Changed != 0 {
		t.Errorf("revalidation changed %d routes, want 0", rv.Changed)
	}
}

// Review item 10: a route whose validated origin changed, its state, code
// and reason text alone being the same, has changed: revalidation replaces
// it.
func TestSameValidationComparesValidatedOrigin(t *testing.T) {
	a := poRoute(seq(64512, 65001))
	a.ROV = types.ROVResult{State: types.ROVValid, Code: types.ROVReasonValid, Reason: "same", ValidatedOrigin: 64500}
	b := *a
	b.ROV.ValidatedOrigin = 64501
	if sameValidation(a, &b) {
		t.Error("sameValidation: a ValidatedOrigin change is not a change")
	}
	b.ROV.ValidatedOrigin = 64500
	if !sameValidation(a, &b) {
		t.Error("sameValidation: identical results differ")
	}
}

// Per-setting resolution of the two settings: a broad group sets the mode,
// a narrower one the AS; the peer in both gets each from its group.
func TestPrivateOriginSettingsFromTwoGroups(t *testing.T) {
	e, _, _ := rovOffEngine(t)
	e.SetROVEnabled(true)
	m, err := peergroup.New([]config.PeerGroupConfig{
		{Name: "edge-routers", Match: scope.Config{Peers: []string{"10.0.0.0/8"}}, PrivateOriginMode: config.PrivateOriginAllPrivate},
		{Name: "dia", Match: inLeakPeer, PrivateOriginAS: testPrivateOriginAS},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.SetPeerGroups(m)
	r := poRoute(seq(64496, 65001))
	p := e.Profile(r)
	if p.PrivateOriginAS != (peergroup.ASN{AS: testPrivateOriginAS, Group: "dia"}) ||
		p.PrivateOriginMode != (peergroup.Mode{Mode: config.PrivateOriginAllPrivate, Group: "edge-routers"}) {
		t.Errorf("profile %+v", p)
	}
	e.ValidateRoute(r)
	if r.ROV.ValidatedOrigin != 0 {
		t.Errorf("all-private from edge-routers: mixed path substituted %+v", r.ROV)
	}
	w := poRoute(seq(64512, 65001))
	e.ValidateRoute(w)
	if w.ROV.ValidatedOrigin != 64500 || !strings.Contains(w.ROV.Reason, "group dia") || !strings.Contains(w.ROV.Reason, "group edge-routers") {
		t.Errorf("whole private: %+v, want AS64500 naming both groups", w.ROV)
	}
}
