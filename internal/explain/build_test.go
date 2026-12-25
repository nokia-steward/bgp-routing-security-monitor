package explain

import (
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/aspa"
)

// The fixture is the demo lab's edge router (FRR, AS65001) behind its
// upstream AS65000, with two caches holding different data:
//
//	VRP 145.102.136.0/22-22 AS1199   cache A only
//	VRP 145.102.0.0/16-24   AS1103   caches A and B
//	VRP 192.0.2.0/24-24     AS65000  cache B only
//	ASPA AS1199  -> AS1103 (A), AS2914 (B): union AS1103 AS2914
//	ASPA AS65000 -> AS64496 (A only)
//
// so attribution must name the right cache, not every cache.

type caches []rtr.CacheInfo

func (c caches) Caches() []rtr.CacheInfo { return c }

var (
	evalAt    = time.Date(2026, 12, 2, 19, 19, 13, 862181964, time.UTC)
	changedA  = time.Date(2026, 12, 2, 19, 18, 37, 488109681, time.UTC)
	changedB  = time.Date(2026, 12, 2, 19, 10, 0, 0, time.UTC)
	edge      = netip.MustParseAddr("172.20.20.2")
	upstream  = netip.MustParseAddr("10.0.0.1")
	vrpLeak   = types.VRP{Prefix: netip.MustParsePrefix("145.102.136.0/22"), ASN: 1199, MaxLength: 22}
	vrpSURF   = types.VRP{Prefix: netip.MustParsePrefix("145.102.0.0/16"), ASN: 1103, MaxLength: 24}
	vrpHijack = types.VRP{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: 65000, MaxLength: 24}
)

type fixture struct {
	vrps   *store.VRPStore
	aspas  *store.ASPAStore
	engine *validation.Engine
	cache  caches
	b      *Builder
	oA, oB store.Owner
}

func newFixture(t *testing.T, defaultProcedure string, peers []config.ASPAPeer) *fixture {
	t.Helper()
	f := &fixture{vrps: store.NewVRPStore(), aspas: store.NewASPAStore()}
	f.oA, _ = f.vrps.NewOwner()
	f.oB, _ = f.vrps.NewOwner()
	f.vrps.AddVRPFrom(f.oA, vrpLeak)
	f.vrps.AddVRPFrom(f.oA, vrpSURF)
	f.vrps.AddVRPFrom(f.oB, vrpSURF)
	f.vrps.AddVRPFrom(f.oB, vrpHijack)
	f.vrps.RebuildIndex()
	f.aspas.Announce(f.oA, 1199, []uint32{1103})
	f.aspas.Announce(f.oB, 1199, []uint32{2914})
	f.aspas.Announce(f.oA, 65000, []uint32{64496})
	f.engine = validation.NewEngine(f.vrps, f.aspas, aspa.NewSelector(defaultProcedure, peers), routetable.New(),
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.cache = caches{
		{ID: "cache-a:3323", Owner: f.oA, Serial: 7, LastSerialChange: changedA, ProtocolVersion: 2},
		{ID: "cache-b:3323", Owner: f.oB, Serial: 40, LastSerialChange: changedB, ProtocolVersion: 2},
	}
	f.b = &Builder{Engine: f.engine, ASPA: f.aspas, Caches: f.cache}
	return f
}

// frrRoute is an Adj-RIB-In route from the upstream as FRR reports it: the
// edge's own AS first.
func frrRoute(prefix string, path ...uint32) *types.Route {
	return &types.Route{
		Router: edge, PeerAddr: upstream, PeerASN: 65000, LocalASN: 65001, RIBType: types.AdjRIBInPre,
		Prefix: netip.MustParsePrefix(prefix), NextHop: upstream,
		ASPath: path, ASPathRaw: []types.ASSegment{{Type: types.ASSegmentSequence, ASNs: path}},
	}
}

func (f *fixture) explain(t *testing.T, r *types.Route) Explanation {
	t.Helper()
	f.engine.ValidateRoute(r) // the stored annotation
	return f.b.Explain(r, "edge", evalAt)
}

func check(t *testing.T, e Explanation, kind string) Check {
	t.Helper()
	for _, c := range e.Checks {
		if c.Kind == kind {
			return c
		}
	}
	t.Fatalf("no %s check in %+v", kind, e.Checks)
	return Check{}
}

func supplied(p *Provenance) map[string][]string {
	out := map[string][]string{}
	if p == nil {
		return out
	}
	for _, c := range p.Caches {
		out[c.CacheID] = c.Supplied
	}
	return out
}

// The lab's route leak, end to end.
func TestExplainLeak(t *testing.T) {
	f := newFixture(t, "upstream", nil)
	e := f.explain(t, frrRoute("145.102.136.0/22", 65001, 65000, 1199))

	// R1: kind selects the detail, name the instance.
	if len(e.Checks) != 2 || e.Checks[0].Kind != KindROV || e.Checks[0].Name != "rov" ||
		e.Checks[1].Kind != KindASPA || e.Checks[1].Name != "aspa" || e.Checks[0].ROV == nil || e.Checks[1].ASPA == nil ||
		e.Checks[0].ASPA != nil || e.Checks[1].ROV != nil {
		t.Fatalf("checks %+v, want rov then aspa, each with only its own detail", e.Checks)
	}

	rov := check(t, e, KindROV)
	if rov.State != "Valid" || rov.Verdict != VerdictPass || rov.ReasonCode != "valid" {
		t.Errorf("rov %s/%s/%s, want Valid/pass/valid", rov.State, rov.Verdict, rov.ReasonCode)
	}
	d := rov.ROV
	if d.OriginASN != 1199 || d.OriginSource != "as_path" || d.CoveringCount != 2 || len(d.Covering) != 2 {
		t.Fatalf("rov detail %+v", d)
	}
	surf, leak := d.Covering[0], d.Covering[1] // shortest prefix first
	if surf.Match != "as_mismatch" || surf.Deciding || !slices.Equal(surf.Caches, []string{"cache-a:3323", "cache-b:3323"}) {
		t.Errorf("145.102.0.0/16 %+v, want as_mismatch held by both caches", surf)
	}
	if leak.Match != "matched" || !leak.Deciding || !slices.Equal(leak.Caches, []string{"cache-a:3323"}) {
		t.Errorf("145.102.136.0/22 %+v, want matched, deciding, held by cache A only", leak)
	}
	if d.Deciding == nil || d.Deciding.Prefix != "145.102.136.0/22" {
		t.Errorf("deciding %+v", d.Deciding)
	}
	if got := supplied(rov.Provenance); len(got) != 1 || !slices.Equal(got["cache-a:3323"], []string{"deciding_vrp"}) {
		t.Errorf("rov provenance %v, want cache A for the deciding VRP only", got)
	}
	// Data age, NDJSON units.
	pc := rov.Provenance.Caches[0]
	if pc.Serial != 7 || pc.ProtocolVersion != 2 || pc.LastSerialChangeAt == nil || !pc.LastSerialChangeAt.Equal(changedA) ||
		pc.DataAgeNs == nil || *pc.DataAgeNs != evalAt.Sub(changedA).Nanoseconds() || rov.Provenance.Attribution != "per-cache" {
		t.Errorf("cache data %+v (attribution %q)", pc, rov.Provenance.Attribution)
	}

	a := check(t, e, KindASPA)
	ad := a.ASPA
	if a.State != "Invalid" || a.Verdict != VerdictFail || a.ReasonCode != "hop_not_authorized" ||
		a.Reason != "hop AS1199 -> AS65000: AS65000 is not among AS1199's providers" {
		t.Errorf("aspa %s/%s/%s %q", a.State, a.Verdict, a.ReasonCode, a.Reason)
	}
	// Gap 2 and #127: received and verified paths apart, with the note.
	if !slices.Equal(ad.ReceivedPath, []uint32{65001, 65000, 1199}) || !slices.Equal(ad.VerifiedPath, []uint32{65000, 1199}) || ad.N != 2 {
		t.Errorf("paths received %v verified %v N %d", ad.ReceivedPath, ad.VerifiedPath, ad.N)
	}
	if !slices.Contains(ad.PathNotes, "leading AS65001 stripped: router's own AS, FRR BMP encoding") {
		t.Errorf("path notes %q, want the leading-local-AS note", ad.PathNotes)
	}
	if ad.Procedure != "upstream" || ad.ProcedureSource.Kind != "default" ||
		ad.ProcedureSource.Detail != "validation.aspa-default-procedure: upstream; no aspa-peers entry for 10.0.0.1 or AS65000" {
		t.Errorf("procedure %s from %+v", ad.Procedure, ad.ProcedureSource)
	}
	// Gap 6: the hop's provider set is the union; caches are the holders.
	if len(ad.Hops) != 1 {
		t.Fatalf("hops %+v", ad.Hops)
	}
	h := ad.Hops[0]
	if h.Ramp != "up" || h.CustomerASN != 1199 || h.ProviderASN != 65000 || h.Authorization != "NotAuthorized" ||
		!slices.Equal(h.Providers, []uint32{1103, 2914}) || !slices.Equal(h.Caches, []string{"cache-a:3323", "cache-b:3323"}) {
		t.Errorf("hop %+v", h)
	}
	if ad.FailingHop == nil || ad.FailingHop.CustomerASN != 1199 || ad.FailingHop.ProviderASN != 65000 {
		t.Errorf("failing hop %+v", ad.FailingHop)
	}
	if ad.Ramps == nil || ad.Ramps.MaxUp != 1 || ad.Ramps.MinUp != 1 || ad.Ramps.MaxDown != nil ||
		ad.Ramps.Test != "max_up_ramp 1 < N 2 -> Invalid" {
		t.Errorf("ramps %+v", ad.Ramps)
	}
	got := supplied(a.Provenance)
	if !slices.Equal(got["cache-a:3323"], []string{"aspa:AS1199"}) || !slices.Equal(got["cache-b:3323"], []string{"aspa:AS1199"}) {
		t.Errorf("aspa provenance %v", got)
	}
	// R4: the default procedure carries its hint.
	if len(e.Hints) != 1 || e.Hints[0].Code != "aspa_default_procedure" ||
		e.Hints[0].Text != "no aspa-peers entry for 10.0.0.1; if it is a provider, set neighbor-role: provider" {
		t.Errorf("hints %+v", e.Hints)
	}
	// Gap 11.
	if e.Posture.Posture != "path-suspect" || e.Posture.Row != 4 || e.Posture.Rule != "row 4: ROV Valid x ASPA Invalid -> path-suspect" ||
		e.Posture.Inputs["rov"] != "Valid" || e.Posture.Inputs["aspa"] != "Invalid" || e.Stored != nil {
		t.Errorf("posture %+v stored %+v", e.Posture, e.Stored)
	}
}

// The hijack: invalid_origin decided by a VRP only cache B holds; the ASPA
// gap is AS64496, absent from every cache.
func TestExplainHijack(t *testing.T) {
	f := newFixture(t, "upstream", nil)
	e := f.explain(t, frrRoute("192.0.2.0/24", 65001, 65000, 64496))
	rov := check(t, e, KindROV)
	if rov.State != "Invalid" || rov.ReasonCode != "invalid_origin" || rov.ROV.Deciding == nil ||
		rov.ROV.Deciding.Match != "as_mismatch" || !slices.Equal(rov.ROV.Deciding.Caches, []string{"cache-b:3323"}) {
		t.Errorf("rov %+v deciding %+v", rov, rov.ROV.Deciding)
	}
	if got := supplied(rov.Provenance); len(got) != 1 || got["cache-b:3323"] == nil {
		t.Errorf("rov provenance %v, want cache B only", got)
	}
	a := check(t, e, KindASPA)
	if a.State != "Unknown" || a.Verdict != VerdictInconclusive || a.ReasonCode != "hop_no_aspa" ||
		a.Reason != "no ASPA for AS64496: hop AS64496 -> AS65000 cannot be verified" {
		t.Errorf("aspa %s/%s %q", a.State, a.ReasonCode, a.Reason)
	}
	if len(a.ASPA.Gaps) != 1 || a.ASPA.Gaps[0] != (Gap{CustomerASN: 64496, Hops: 1}) || a.ASPA.FailingHop != nil {
		t.Errorf("gaps %+v failing %+v", a.ASPA.Gaps, a.ASPA.FailingHop)
	}
	got := supplied(a.Provenance)
	if !slices.Equal(got["cache-a:3323"], []string{"absence:AS64496"}) || !slices.Equal(got["cache-b:3323"], []string{"absence:AS64496"}) {
		t.Errorf("aspa provenance %v, want absence from both caches", got)
	}
	if e.Posture.Row != 1 || e.Posture.Rule != "row 1: ROV Invalid x any ASPA -> origin-invalid" {
		t.Errorf("posture %+v", e.Posture)
	}
}

// No covering VRP: every cache agrees by absence.
func TestExplainNotFound(t *testing.T) {
	f := newFixture(t, "upstream", nil)
	e := f.explain(t, frrRoute("203.0.113.0/24", 65001, 65000))
	rov := check(t, e, KindROV)
	if rov.State != "NotFound" || rov.Verdict != VerdictInconclusive || rov.ROV.Deciding != nil || rov.ROV.CoveringCount != 0 {
		t.Errorf("rov %+v", rov)
	}
	got := supplied(rov.Provenance)
	if !slices.Equal(got["cache-a:3323"], []string{"absence"}) || !slices.Equal(got["cache-b:3323"], []string{"absence"}) {
		t.Errorf("provenance %v", got)
	}
	a := check(t, e, KindASPA)
	if a.State != "Valid" || a.ReasonCode != "single_as_path" || a.ASPA.N != 1 || a.ASPA.Ramps.Test != "N 1: Valid without lookups" {
		t.Errorf("aspa %+v ramps %+v", a, a.ASPA.Ramps)
	}
}

// R2 / gap 7: attribution reads the owner masks of the published index, so a
// VRP cache B announces mid-sync (before its End of Data) is not attributed
// to it until the index is rebuilt.
func TestExplainAttributionExactMidSync(t *testing.T) {
	f := newFixture(t, "upstream", nil)
	r := frrRoute("145.102.136.0/22", 65001, 65000, 1199)
	f.vrps.AddVRPFrom(f.oB, vrpLeak) // in flight: not published
	e := f.explain(t, r)
	if got := check(t, e, KindROV).ROV.Deciding.Caches; !slices.Equal(got, []string{"cache-a:3323"}) {
		t.Errorf("mid-sync: deciding VRP held by %v, want cache A only, as published", got)
	}
	f.vrps.RebuildIndex() // cache B's End of Data
	e = f.b.Explain(r, "edge", evalAt)
	if got := check(t, e, KindROV).ROV.Deciding.Caches; !slices.Equal(got, []string{"cache-a:3323", "cache-b:3323"}) {
		t.Errorf("published: deciding VRP held by %v, want both", got)
	}
}

// A VRP no cache's client put there (snapshot restore, demo) is unattributed.
func TestExplainUnattributed(t *testing.T) {
	f := newFixture(t, "upstream", nil)
	f.vrps.AddVRP(types.VRP{Prefix: netip.MustParsePrefix("198.51.100.0/24"), ASN: 65000, MaxLength: 24})
	f.vrps.RebuildIndex()
	rov := check(t, f.explain(t, frrRoute("198.51.100.0/24", 65001, 65000)), KindROV)
	if rov.State != "Valid" || !slices.Equal(rov.Provenance.Unattributed, []string{"deciding_vrp"}) ||
		len(rov.Provenance.Caches) != 0 || len(rov.ROV.Deciding.Caches) != 0 {
		t.Errorf("rov %s provenance %+v deciding caches %v", rov.State, rov.Provenance, rov.ROV.Deciding.Caches)
	}
}

// Gap 1: a downstream verdict shows both ramps, each hop's ramp, and the
// configured source; the neighbor-AS check ran and passed (gap 4); no
// default-procedure hint.
func TestExplainDownstream(t *testing.T) {
	f := newFixture(t, "upstream", []config.ASPAPeer{{Address: "10.0.0.1", NeighborRole: "provider"}})
	e := f.explain(t, frrRoute("145.102.136.0/22", 65001, 65000, 1199))
	a := check(t, e, KindASPA)
	ad := a.ASPA
	if a.State != "Valid" || a.ReasonCode != "ramps_cover_path" || ad.Procedure != "downstream" ||
		ad.ProcedureSource.Kind != "config-address" ||
		ad.ProcedureSource.Detail != "validation.aspa-peers entry for address 10.0.0.1, neighbor-role provider" {
		t.Errorf("aspa %s/%s %s from %+v", a.State, a.ReasonCode, ad.Procedure, ad.ProcedureSource)
	}
	if len(ad.Hops) != 2 || ad.Hops[0].Ramp != "up" || ad.Hops[1].Ramp != "down" ||
		ad.Hops[1].CustomerASN != 65000 || ad.Hops[1].ProviderASN != 1199 || !slices.Equal(ad.Hops[1].Caches, []string{"cache-a:3323"}) {
		t.Errorf("hops %+v", ad.Hops)
	}
	r := ad.Ramps
	if r == nil || r.MaxDown == nil || r.MinDown == nil || r.MaxUp != 1 || r.MinUp != 1 || *r.MaxDown != 1 || *r.MinDown != 1 ||
		r.Test != "min_up_ramp 1 + min_down_ramp 1 >= N 2 -> Valid" {
		t.Errorf("ramps %+v", r)
	}
	if !ad.NeighborCheck.Applied || !ad.NeighborCheck.Passed {
		t.Errorf("neighbor check %+v, want applied and passed on the stripped path", ad.NeighborCheck)
	}
	if len(e.Hints) != 0 {
		t.Errorf("hints %+v, want none for a configured procedure", e.Hints)
	}
}

// Gap 4: a failed neighbor-AS check is applied, not passed, with its reason.
func TestExplainNeighborCheckFailed(t *testing.T) {
	f := newFixture(t, "upstream", []config.ASPAPeer{{Address: "10.0.0.1", NeighborRole: "customer"}})
	a := check(t, f.explain(t, frrRoute("145.102.136.0/22", 64998, 65000, 1199)), KindASPA)
	nc := a.ASPA.NeighborCheck
	if a.State != "Invalid" || a.ReasonCode != "neighbor_as_check_failed" || !nc.Applied || nc.Passed ||
		!strings.HasPrefix(nc.Reason, "neighbor-AS check failed") {
		t.Errorf("aspa %s/%s neighbor check %+v", a.State, a.ReasonCode, nc)
	}
}

// Gap 3: an AS_SET is Unverifiable with a reason naming the segment.
func TestExplainASSet(t *testing.T) {
	f := newFixture(t, "upstream", nil)
	r := frrRoute("145.102.136.0/22", 65000, 64500, 64501)
	r.ASPathRaw = []types.ASSegment{{Type: types.ASSegmentSequence, ASNs: []uint32{65000}},
		{Type: types.ASSegmentSet, ASNs: []uint32{64500, 64501}}}
	a := check(t, f.explain(t, r), KindASPA)
	if a.State != "Unverifiable" || a.ReasonCode != "as_set" ||
		a.Reason != "not ASPA-verified: AS_PATH segment 2 is an AS_SET {64500 64501}" || a.ASPA.Ramps != nil {
		t.Errorf("aspa %s/%s %q ramps %+v", a.State, a.ReasonCode, a.Reason, a.ASPA.Ramps)
	}
}

// Gap 5: the configured default is named, auto included, and a Loc-RIB
// route's hint is keyed on the path's first AS.
func TestExplainDefaultSettingAndLocRIB(t *testing.T) {
	f := newFixture(t, "auto", nil)
	r := &types.Route{Router: edge, PeerType: types.PeerTypeLocRIB, PeerAddr: netip.IPv4Unspecified(),
		PeerASN: 65001, LocalASN: 65001, RIBType: types.LocRIB, Prefix: netip.MustParsePrefix("145.102.136.0/22"),
		ASPath: []uint32{65001, 65000, 1199}, ASPathRaw: []types.ASSegment{{Type: types.ASSegmentSequence, ASNs: []uint32{65001, 65000, 1199}}}}
	e := f.explain(t, r)
	ad := check(t, e, KindASPA).ASPA
	want := "validation.aspa-default-procedure: auto (a Loc-RIB route has no session to take a BGP Role from: upstream); no aspa-peers asn entry for AS65000 (the path's first AS)"
	if ad.ProcedureSource.Detail != want {
		t.Errorf("detail %q, want %q", ad.ProcedureSource.Detail, want)
	}
	if len(e.Hints) != 1 || e.Hints[0].Text != "no aspa-peers entry for AS65000 (the path's first AS); if it is a provider, set neighbor-role: provider" {
		t.Errorf("hints %+v", e.Hints)
	}
	if ad.NeighborCheck.Applied || !strings.Contains(ad.NeighborCheck.Reason, "Loc-RIB") {
		t.Errorf("neighbor check %+v", ad.NeighborCheck)
	}
}

// With aspa-default-procedure auto, explain says the session's BGP Roles set
// the neighbor-role, or why they did not.
func TestExplainBGPRole(t *testing.T) {
	f := newFixture(t, "auto", nil)
	route := func(peerASN, localASN uint32, role types.BGPRole) *types.Route {
		r := frrRoute("145.102.136.0/22", peerASN, 1199)
		r.PeerASN, r.LocalASN, r.NeighborRole = peerASN, localASN, role
		return r
	}
	for _, tc := range []struct {
		name                     string
		r                        *types.Route
		kind, detail, role, from string
		checkApplied             bool
		checkReason              string
		hints                    int
	}{
		{"provider", route(65000, 65001, types.RoleProvider), "bgp-role",
			"the session's BGP Roles, neighbor-role provider; no aspa-peers entry or peer-group neighbor-role for 10.0.0.1",
			"provider", "the session's BGP Roles", true, "the peer's", 0},
		{"route server", route(65000, 65001, types.RoleRS), "bgp-role",
			"the session's BGP Roles, neighbor-role rs; no aspa-peers entry or peer-group neighbor-role for 10.0.0.1",
			"rs", "the session's BGP Roles", false, "route-server peer", 0},
		{"restored from a snapshot: router AS not known", route(65000, 0, types.RoleProvider), "bgp-role",
			"the session's BGP Roles, neighbor-role provider; no aspa-peers entry or peer-group neighbor-role for 10.0.0.1",
			"provider", "the session's BGP Roles", false, "the session's BGP Roles enable the check once it is", 0},
		{"no role", route(65000, 65001, types.RoleNone), "default",
			"validation.aspa-default-procedure: auto (no BGP Role known for the session: upstream); no aspa-peers entry for 10.0.0.1 or AS65000",
			"", "validation.aspa-default-procedure", false, "the neighbor's role is not known", 1},
		{"iBGP", route(65001, 65001, types.RoleNone), "default",
			"validation.aspa-default-procedure: auto (an iBGP session has no BGP Role: upstream); no aspa-peers entry for 10.0.0.1 or AS65001",
			"", "validation.aspa-default-procedure", false, "the neighbor's role is not known", 1},
	} {
		e := f.explain(t, tc.r)
		ad := check(t, e, KindASPA).ASPA
		if ad.ProcedureSource.Kind != tc.kind || ad.ProcedureSource.Detail != tc.detail {
			t.Errorf("%s: source %s %q, want %s %q", tc.name, ad.ProcedureSource.Kind, ad.ProcedureSource.Detail, tc.kind, tc.detail)
		}
		if nr := e.Settings.NeighborRole; nr.Value != tc.role || nr.From != tc.from {
			t.Errorf("%s: neighbor-role %+v, want %q from %q", tc.name, nr, tc.role, tc.from)
		}
		if nc := ad.NeighborCheck; nc.Applied != tc.checkApplied || !strings.Contains(nc.Reason, tc.checkReason) {
			t.Errorf("%s: neighbor check %+v, want applied %v, %q", tc.name, nc, tc.checkApplied, tc.checkReason)
		}
		if len(e.Hints) != tc.hints {
			t.Errorf("%s: hints %+v, want %d", tc.name, e.Hints, tc.hints)
		}
	}
}

// Gap 12: with no ASPA data, provenance names the caches below RTR v2.
func TestExplainNoASPAData(t *testing.T) {
	f := newFixture(t, "upstream", nil)
	f.cache[1].ProtocolVersion = 1
	f.engine.SetASPAData(false)
	a := check(t, f.explain(t, frrRoute("145.102.136.0/22", 65001, 65000, 1199)), KindASPA)
	got := supplied(a.Provenance)
	if a.State != "Unknown" || a.ReasonCode != "no_aspa_data" || len(got) != 1 ||
		!slices.Equal(got["cache-b:3323"], []string{"no_aspa_session"}) || a.Provenance.Caches[0].ProtocolVersion != 1 {
		t.Errorf("aspa %s/%s provenance %+v", a.State, a.ReasonCode, a.Provenance)
	}
	if len(a.ASPA.VerifiedPath) != 0 || a.ASPA.Procedure != "" {
		t.Errorf("verified %v procedure %q, want none: ASPA did not run", a.ASPA.VerifiedPath, a.ASPA.Procedure)
	}
}

// ROV off: NotEvaluated, and the posture says it was counted as NotFound.
func TestExplainROVOff(t *testing.T) {
	f := newFixture(t, "upstream", nil)
	f.engine.SetROVEnabled(false)
	e := f.explain(t, frrRoute("145.102.136.0/22", 65001, 65000, 1199))
	rov := check(t, e, KindROV)
	if rov.State != "NotEvaluated" || rov.Verdict != VerdictNotEvaluated || rov.ReasonCode != "disabled" || rov.ROV != nil {
		t.Errorf("rov %+v", rov)
	}
	if len(e.Posture.Substitutions) != 1 || e.Posture.Substitutions[0] != (Substitution{Check: "rov", State: "NotEvaluated", CountedAs: "NotFound"}) ||
		e.Posture.Row != 6 {
		t.Errorf("posture %+v", e.Posture)
	}
}

// ROV off with no leak: posture not-evaluated, row 8, with no ROV
// substitution (ROV is not read as NotFound).
func TestExplainROVOffNotEvaluated(t *testing.T) {
	f := newFixture(t, "upstream", nil)
	f.engine.SetROVEnabled(false)
	e := f.explain(t, frrRoute("192.0.2.0/24", 65001, 65000, 64511)) // no ASPA for 64511: Unknown
	if e.Posture.Posture != string(types.PostureNotEvaluated) || e.Posture.Row != 8 || len(e.Posture.Substitutions) != 0 {
		t.Errorf("posture %+v, want not-evaluated, row 8, no substitutions", e.Posture)
	}
	if !strings.Contains(e.Posture.Rule, "row 8") {
		t.Errorf("rule %q, want row 8", e.Posture.Rule)
	}
}

// A stored annotation older than the stores (revalidation pending) is shown.
func TestExplainStoredDiffers(t *testing.T) {
	f := newFixture(t, "upstream", nil)
	r := frrRoute("192.0.2.0/24", 65001, 65000, 64496)
	f.engine.ValidateRoute(r) // origin-invalid
	f.vrps.AddVRPFrom(f.oA, types.VRP{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: 64496, MaxLength: 24})
	f.vrps.RebuildIndex()
	e := f.b.Explain(r, "edge", evalAt)
	if e.Posture.Posture != "origin-only" || e.Stored == nil || e.Stored.ROV != "Invalid" || e.Stored.Posture != "origin-invalid" {
		t.Errorf("posture %s stored %+v", e.Posture.Posture, e.Stored)
	}
}
