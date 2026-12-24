package peergroup

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

func boolp(b bool) *bool { return &b }

var (
	upe1 = netip.MustParseAddr("10.0.0.1")
	upe2 = netip.MustParseAddr("10.0.0.2")
	ce   = netip.MustParseAddr("10.20.1.1")
)

const mobileRD = 65000<<32 | 100

// vrfNames names RD 65000:100 internet-mobile on every router.
func vrfNames(_ netip.Addr, rd uint64) string {
	switch rd {
	case 0:
		return scope.VRFGlobal
	case mobileRD:
		return "internet-mobile"
	}
	return ""
}

func newMatcher(t *testing.T, cfgs []config.PeerGroupConfig, sysNames map[netip.Addr]string) *Matcher {
	t.Helper()
	m, err := New(cfgs, vrfNames, func(a netip.Addr) string { return sysNames[a] })
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// Antoine's mobile example (#154 review): each setting from the first
// matching group that sets it, so 10.20.1.1 in internet-mobile gets rov
// false from mobile-no-rov and neighbor-role customer from
// mobile-customers. A peer only the first group matches gets rov false and
// no neighbor-role.
func TestPerSettingResolution(t *testing.T) {
	m := newMatcher(t, []config.PeerGroupConfig{
		{Name: "mobile-no-rov", Match: scope.Config{VRFs: []string{"internet-mobile"}}, ROV: boolp(false)},
		{Name: "mobile-customers", Match: scope.Config{VRFs: []string{"internet-mobile"}, Peers: []string{"10.20.0.0/16"}}, NeighborRole: "customer"},
	}, nil)

	p := m.ForPeer(types.NewPeerRef(upe1, mobileRD, ce), 65001)
	if !slices.Equal(p.Groups, []string{"mobile-no-rov", "mobile-customers"}) {
		t.Errorf("groups %v, want both, in order", p.Groups)
	}
	if p.ROV != (Switch{Set: true, On: false, Group: "mobile-no-rov"}) {
		t.Errorf("rov %+v, want off from mobile-no-rov", p.ROV)
	}
	if p.NeighborRole != (Role{Role: "customer", Group: "mobile-customers"}) {
		t.Errorf("neighbor-role %+v, want customer from mobile-customers", p.NeighborRole)
	}
	if p.ASPA.Set {
		t.Errorf("aspa %+v, want unset: no group sets it", p.ASPA)
	}

	q := m.ForPeer(types.NewPeerRef(upe1, mobileRD, netip.MustParseAddr("192.0.2.9")), 65001)
	if !slices.Equal(q.Groups, []string{"mobile-no-rov"}) || q.ROV.Group != "mobile-no-rov" || q.NeighborRole.Role != "" {
		t.Errorf("peer outside 10.20.0.0/16: %+v", q)
	}
}

// A later group does not override a setting an earlier matching group set;
// it still supplies the settings the earlier one left unset.
func TestLaterGroupDoesNotOverride(t *testing.T) {
	m := newMatcher(t, []config.PeerGroupConfig{
		{Name: "first", Match: scope.Config{Peers: []string{"10.20.0.0/16"}}, ROV: boolp(false), NeighborRole: "provider"},
		{Name: "second", ROV: boolp(true), ASPA: boolp(false), NeighborRole: "customer"},
	}, nil)
	p := m.ForPeer(types.NewPeerRef(upe1, 0, ce), 65001)
	if on, g := p.ROV.Resolve(true); on || g != "first" {
		t.Errorf("rov %v from %q, want off from first", on, g)
	}
	if p.NeighborRole != (Role{Role: "provider", Group: "first"}) {
		t.Errorf("neighbor-role %+v, want provider from first", p.NeighborRole)
	}
	if on, g := p.ASPA.Resolve(true); on || g != "second" {
		t.Errorf("aspa %v from %q, want off from second (first leaves it unset)", on, g)
	}
}

// A setting no matching group sets falls through to validation.*: Resolve
// returns the global value and no group.
func TestUnsetFallsThroughToGlobal(t *testing.T) {
	m := newMatcher(t, []config.PeerGroupConfig{
		{Name: "dia", Match: scope.Config{Peers: []string{"10.20.0.0/16"}}, NeighborRole: "customer"},
		{Name: "elsewhere", Match: scope.Config{Peers: []string{"192.0.2.0/24"}}, ROV: boolp(false)},
	}, nil)
	p := m.ForPeer(types.NewPeerRef(upe1, 0, ce), 65001)
	for _, global := range []bool{true, false} {
		if on, g := p.ROV.Resolve(global); on != global || g != "" {
			t.Errorf("rov with validation.rov %v: %v from %q, want the global value", global, on, g)
		}
		if on, g := p.ASPA.Resolve(global); on != global || g != "" {
			t.Errorf("aspa with validation.aspa %v: %v from %q, want the global value", global, on, g)
		}
	}
	// An unmatched peer gets the zero Profile.
	if q := m.ForPeer(types.NewPeerRef(upe1, 0, netip.MustParseAddr("198.51.100.1")), 3356); q.Groups != nil || q.ROV.Set || q.ASPA.Set || q.NeighborRole.Role != "" {
		t.Errorf("unmatched peer: %+v, want the zero Profile", q)
	}
}

func TestNilMatcher(t *testing.T) {
	var m *Matcher
	if p := m.ForPeer(types.NewPeerRef(upe1, 0, ce), 1); p.Groups != nil {
		t.Errorf("nil Matcher ForPeer = %+v", p)
	}
	if p := m.ForLocRIB(upe1, 0, 1); p.Groups != nil {
		t.Errorf("nil Matcher ForLocRIB = %+v", p)
	}
	if m.TurnsASPAOn() {
		t.Error("nil Matcher TurnsASPAOn")
	}
	m.Invalidate(upe1) // must not panic
	if got, err := New(nil, nil, nil); got != nil || err != nil {
		t.Errorf("New(no groups) = %v, %v, want nil, nil", got, err)
	}
}

func TestTurnsASPAOn(t *testing.T) {
	for _, tc := range []struct {
		aspa *bool
		want bool
	}{{nil, false}, {boolp(false), false}, {boolp(true), true}} {
		m := newMatcher(t, []config.PeerGroupConfig{{Name: "a", ASPA: tc.aspa}}, nil)
		if got := m.TurnsASPAOn(); got != tc.want {
			t.Errorf("aspa %v: TurnsASPAOn %v, want %v", tc.aspa, got, tc.want)
		}
	}
}

// Loc-RIB routes match on router, VRF and the neighbor AS from the path;
// a group that lists peers never matches them.
func TestLocRIB(t *testing.T) {
	m := newMatcher(t, []config.PeerGroupConfig{
		{Name: "by-peer", Match: scope.Config{Peers: []string{"0.0.0.0/0", "::/0"}}, ROV: boolp(false)},
		{Name: "transit", Match: scope.Config{VRFs: []string{"global"}, ASNs: []string{"3356", "2914"}}, NeighborRole: "provider"},
	}, nil)
	if p := m.ForLocRIB(upe1, 0, 2914); !slices.Equal(p.Groups, []string{"transit"}) || p.ROV.Set {
		t.Errorf("Loc-RIB via 2914: %+v, want transit only", p)
	}
	if p := m.ForLocRIB(upe1, 0, 64500); p.Groups != nil {
		t.Errorf("Loc-RIB via 64500: %+v, want no group", p)
	}
	if p := m.ForLocRIB(upe1, mobileRD, 2914); p.Groups != nil {
		t.Errorf("Loc-RIB in internet-mobile via 2914: %+v, want no group", p)
	}
}

// IPv4-mapped peer and router addresses match as plain IPv4.
func TestMappedAddresses(t *testing.T) {
	m := newMatcher(t, []config.PeerGroupConfig{
		{Name: "dia", Match: scope.Config{Routers: []string{"10.0.0.1"}, Peers: []string{"10.20.0.0/16"}}},
	}, nil)
	ref := types.PeerRef{Router: netip.MustParseAddr("::ffff:10.0.0.1"), Addr: netip.MustParseAddr("::ffff:10.20.1.1")}
	if p := m.ForPeer(ref, 1); !slices.Equal(p.Groups, []string{"dia"}) {
		t.Errorf("mapped addresses: %+v, want dia", p)
	}
}

// A sysName router pattern applies once Invalidate drops the result
// cached before the router's Initiation.
func TestSysNameAfterInvalidate(t *testing.T) {
	names := map[netip.Addr]string{}
	m := newMatcher(t, []config.PeerGroupConfig{
		{Name: "upe", Match: scope.Config{Routers: []string{"upe-*"}}},
	}, names)
	ref := types.NewPeerRef(upe2, 0, ce)
	if p := m.ForPeer(ref, 1); p.Groups != nil {
		t.Fatalf("before Initiation: %+v, want no group", p)
	}
	names[upe2] = "upe-jed-1"
	if p := m.ForPeer(ref, 1); p.Groups != nil {
		t.Errorf("cached before Initiation: %+v, want still no group", p)
	}
	m.Invalidate(netip.MustParseAddr("::ffff:10.0.0.2"))
	if p := m.ForPeer(ref, 1); !slices.Equal(p.Groups, []string{"upe"}) {
		t.Errorf("after Invalidate: %+v, want upe", p)
	}
}

// Startup warnings: a group that sets nothing, or whose every setting an
// earlier, wider group already sets, warns; anything else does not.
func TestWarnings(t *testing.T) {
	mobile := scope.Config{VRFs: []string{"internet-mobile"}}
	mobileCE := scope.Config{VRFs: []string{"internet-mobile"}, Peers: []string{"10.20.0.0/16"}}
	for _, tc := range []struct {
		name   string
		groups []config.PeerGroupConfig
		warn   []string // a substring per expected warning, in order
	}{
		{"sets nothing", []config.PeerGroupConfig{{Name: "label", Match: mobile}},
			[]string{`"label" sets no setting`}},
		{"after a catch-all setting the same", []config.PeerGroupConfig{
			{Name: "all", ROV: boolp(true)},
			{Name: "mobile", Match: mobile, ROV: boolp(false)},
		}, []string{`"mobile" never supplies a setting: rov by "all"`}},
		{"after a wider group setting the same", []config.PeerGroupConfig{
			{Name: "mobile-no-rov", Match: mobile, ROV: boolp(false)},
			{Name: "mobile-ce", Match: mobileCE, ROV: boolp(true)},
		}, []string{`"mobile-ce" never supplies a setting: rov by "mobile-no-rov"`}},
		{"after a wider prefix and ASN range", []config.PeerGroupConfig{
			{Name: "wide", Match: scope.Config{Peers: []string{"10.0.0.0/8"}, ASNs: []string{"64512-65534"}}, NeighborRole: "customer"},
			{Name: "narrow", Match: scope.Config{Peers: []string{"10.20.0.0/16"}, ASNs: []string{"65001"}}, NeighborRole: "peer"},
		}, []string{`"narrow" never supplies`}},
		// Antoine's mobile example: the second group supplies neighbor-role.
		{"mobile example", []config.PeerGroupConfig{
			{Name: "mobile-no-rov", Match: mobile, ROV: boolp(false)},
			{Name: "mobile-customers", Match: mobileCE, NeighborRole: "customer"},
		}, nil},
		// One setting shadowed, another not: only the shadowed one is named.
		{"partly shadowed", []config.PeerGroupConfig{
			{Name: "all", ROV: boolp(true)},
			{Name: "mobile", Match: mobile, ROV: boolp(false), ASPA: boolp(false)},
		}, []string{`"mobile": rov: false never applies`}},
		// The earlier group is narrower: peers outside it get the setting.
		{"after a narrower group", []config.PeerGroupConfig{
			{Name: "mobile-ce", Match: mobileCE, ROV: boolp(true)},
			{Name: "mobile", Match: mobile, ROV: boolp(false)},
		}, nil},
		// Disjoint matches.
		{"disjoint", []config.PeerGroupConfig{
			{Name: "mobile", Match: mobile, ROV: boolp(false)},
			{Name: "global", Match: scope.Config{VRFs: []string{"global"}}, ROV: boolp(false)},
		}, nil},
		// An earlier group with an extra dimension is narrower.
		{"earlier restricts another dimension", []config.PeerGroupConfig{
			{Name: "upe-mobile", Match: scope.Config{Routers: []string{"upe-*"}, VRFs: []string{"internet-mobile"}}, ROV: boolp(false)},
			{Name: "mobile", Match: mobile, ROV: boolp(true)},
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Warnings(tc.groups)
			if len(got) != len(tc.warn) {
				t.Fatalf("warnings %q, want %d", got, len(tc.warn))
			}
			for i, w := range tc.warn {
				if !strings.Contains(got[i], w) {
					t.Errorf("warning %q, want it to contain %q", got[i], w)
				}
			}
		})
	}
}

func TestCount(t *testing.T) {
	c := Count([]config.PeerGroupConfig{
		{Name: "a", ROV: boolp(false)},
		{Name: "b", ROV: boolp(true), ASPA: boolp(false), NeighborRole: "customer"},
		{Name: "c"},
	})
	if c != (Counts{Groups: 3, ROV: 2, ASPA: 1, NeighborRole: 1}) {
		t.Errorf("Count = %+v", c)
	}
}

// private-origin-as and private-origin-mode resolve each from the first
// matching group that sets it, independently.
func TestPrivateOriginResolution(t *testing.T) {
	m := newMatcher(t, []config.PeerGroupConfig{
		{Name: "dia", Match: scope.Config{Peers: []string{"10.20.0.0/16"}}, PrivateOriginAS: 3215},
		{Name: "all", PrivateOriginMode: "all-private", PrivateOriginAS: 64500},
	}, nil)
	p := m.ForPeer(types.NewPeerRef(upe1, 0, ce), 65001)
	if p.PrivateOriginAS != (ASN{AS: 3215, Group: "dia"}) || p.PrivateOriginMode != (Mode{Mode: "all-private", Group: "all"}) {
		t.Errorf("CE in dia: %+v / %+v", p.PrivateOriginAS, p.PrivateOriginMode)
	}
	q := m.ForPeer(types.NewPeerRef(upe1, 0, netip.MustParseAddr("192.0.2.1")), 65001)
	if q.PrivateOriginAS != (ASN{AS: 64500, Group: "all"}) {
		t.Errorf("other peer: %+v", q.PrivateOriginAS)
	}

	// Two matching groups set each setting: the first that does wins.
	m = newMatcher(t, []config.PeerGroupConfig{
		{Name: "narrow", Match: scope.Config{Peers: []string{"10.20.0.0/16"}}, PrivateOriginMode: "nearest-public"},
		{Name: "wide-as", PrivateOriginAS: 3215},
		{Name: "wide", PrivateOriginMode: "all-private", PrivateOriginAS: 64500},
	}, nil)
	p = m.ForPeer(types.NewPeerRef(upe1, 0, ce), 65001)
	if p.PrivateOriginMode != (Mode{Mode: "nearest-public", Group: "narrow"}) || p.PrivateOriginAS != (ASN{AS: 3215, Group: "wide-as"}) {
		t.Errorf("first setter wins: %+v / %+v", p.PrivateOriginMode, p.PrivateOriginAS)
	}
}

// A private-origin-mode with no private-origin-as in any group warns; with
// one somewhere, it does not (whether their matches overlap is not judged).
func TestWarningsPrivateOriginMode(t *testing.T) {
	got := Warnings([]config.PeerGroupConfig{{Name: "edge", PrivateOriginMode: "all-private"}})
	if len(got) != 1 || !strings.Contains(got[0], `"edge" sets private-origin-mode, but no peer group sets private-origin-as`) {
		t.Errorf("mode alone: %q", got)
	}
	got = Warnings([]config.PeerGroupConfig{
		{Name: "edge", PrivateOriginMode: "all-private"},
		{Name: "dia", Match: scope.Config{Peers: []string{"10.20.0.0/16"}}, PrivateOriginAS: 3215},
	})
	if len(got) != 0 {
		t.Errorf("mode and an AS: %q", got)
	}
	// The new settings count as settings for shadowing.
	got = Warnings([]config.PeerGroupConfig{
		{Name: "all", PrivateOriginAS: 3215},
		{Name: "dia", Match: scope.Config{Peers: []string{"10.20.0.0/16"}}, PrivateOriginAS: 64500},
	})
	if len(got) != 1 || !strings.Contains(got[0], `"dia" never supplies a setting: private-origin-as by "all"`) {
		t.Errorf("shadowed private-origin-as: %q", got)
	}
}
