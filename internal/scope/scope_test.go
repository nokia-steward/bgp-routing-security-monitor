package scope

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

func TestGlob(t *testing.T) {
	for _, tc := range []struct {
		pattern, s string
		want       bool
	}{
		{"pe-*", "pe-1", true},
		{"pe-*", "pe-", true},
		{"pe-*", "upe-1", false},
		{"*-1", "upe-1", true},
		{"u?e-*", "upe-12", true},
		{"u?e-*", "ue-12", false},
		{"*a*b*", "xxaxxbxx", true},
		{"*a*b", "xxaxxbxxc", false},
		{"[ab]", "a", false}, // no character classes: '[' is literal
		{"a/b*", "a/bc", true},
		{"", "", true},
		{"", "x", false},
		{"*", "", true},
	} {
		if got := glob(tc.pattern, tc.s); got != tc.want {
			t.Errorf("glob(%q, %q) = %v, want %v", tc.pattern, tc.s, got, tc.want)
		}
	}
}

// ParseRD reads every text FormatRD writes back to the same distinguisher.
func TestParseRDRoundTrip(t *testing.T) {
	for _, rd := range []uint64{
		0x0000_fde8_00000064,  // 65000:100
		0x0000_0001_ffffffff,  // 1:4294967295
		0x0001_c0000201_0064,  // 192.0.2.1:100
		0x0002_0001_0001_0064, // 65537L:100
		0x0002_0000_fde8_0064, // 65000L:100, apart from 65000:100
		0x0009_0000_0000_0001, // unknown type: hex
	} {
		text := types.FormatRD(rd)
		got, err := ParseRD(text)
		if err != nil || got != rd {
			t.Errorf("ParseRD(%q) = %#x, %v; want %#x", text, got, err, rd)
		}
	}
	// A 4-byte AS without the L, as router configs write it, is type 2.
	if got, err := ParseRD("4200000000:7"); err != nil || types.FormatRD(got) != "4200000000L:7" {
		t.Errorf("ParseRD(4200000000:7) = %q, %v; want 4200000000L:7", types.FormatRD(got), err)
	}
	for _, bad := range []string{"", "65000", ":1", "65000:", "0:0", "65000:x", "65000L:65536", "192.0.2.1:65536",
		"2001:db8::1:5", "65000:4294967296", "0x12", "foo:1"} {
		if _, err := ParseRD(bad); err == nil {
			t.Errorf("ParseRD(%q) accepted", bad)
		}
	}
}

func TestRDPattern(t *testing.T) {
	rd := func(s string) uint64 {
		v, err := ParseRD(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, tc := range []struct {
		pattern string
		match   []string
		miss    []string
	}{
		{"65000:100", []string{"65000:100"}, []string{"65000:1000", "65000L:100"}},
		{"65000:1*", []string{"65000:1", "65000:100", "65000:1999"}, []string{"65000:200", "65001:100", "65000L:100"}},
		{"65000:?00", []string{"65000:100", "65000:200"}, []string{"65000:1000", "65000:00"}},
		{"192.0.2.1:*", []string{"192.0.2.1:7"}, []string{"192.0.2.2:7"}},
		{"4200000000:*", []string{"4200000000L:9"}, []string{"65000:9"}},
		{"65000L:*", []string{"65000L:9"}, []string{"65000:9"}},
	} {
		p, err := ParseRDPattern(tc.pattern)
		if err != nil {
			t.Fatalf("ParseRDPattern(%q): %v", tc.pattern, err)
		}
		for _, m := range tc.match {
			if !p.Match(rd(m)) {
				t.Errorf("%q does not match %s", tc.pattern, m)
			}
		}
		for _, m := range tc.miss {
			if p.Match(rd(m)) {
				t.Errorf("%q matches %s", tc.pattern, m)
			}
		}
		if p.Match(0) {
			t.Errorf("%q matches the zero distinguisher", tc.pattern)
		}
	}
	// Wildcards only after the colon, digits only there.
	for _, bad := range []string{"6500*:1", "*:100", "65000:1a*", "foo:*", "2001:db8::*"} {
		if _, err := ParseRDPattern(bad); err == nil {
			t.Errorf("ParseRDPattern(%q) accepted", bad)
		}
	}
}

func TestRouterPattern(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")
	for _, tc := range []struct {
		pattern string
		addr    netip.Addr
		name    string
		want    bool
	}{
		{"192.0.2.1", a, "", true},
		{"::ffff:192.0.2.1", a, "", true},
		{"192.0.2.0/24", a, "", true},
		{"192.0.2.0/24", b, "", false},
		{"upe-*", a, "upe-1", true},
		{"upe-*", a, "pe-1", false},
		{"upe-*", a, "", false}, // a sysName pattern never matches an unknown name
		{"upe-1", b, "upe-1", true},
	} {
		p, err := ParseRouterPattern(tc.pattern)
		if err != nil {
			t.Fatalf("ParseRouterPattern(%q): %v", tc.pattern, err)
		}
		if got := p.Match(tc.addr, tc.name); got != tc.want {
			t.Errorf("%q.Match(%s, %q) = %v, want %v", tc.pattern, tc.addr, tc.name, got, tc.want)
		}
	}
	for _, bad := range []string{"", " pe", "pe 1", "10.0.0.0/33", "a/b"} {
		if _, err := ParseRouterPattern(bad); err == nil {
			t.Errorf("ParseRouterPattern(%q) accepted", bad)
		}
	}
}

func TestParseASNRange(t *testing.T) {
	if r, err := ParseASNRange("64512-65534"); err != nil || r != (ASNRange{64512, 65534}) {
		t.Errorf("range: %v %v", r, err)
	}
	if r, err := ParseASNRange("65000"); err != nil || r != (ASNRange{65000, 65000}) {
		t.Errorf("single: %v %v", r, err)
	}
	for _, bad := range []string{"", "x", "2-1", "1-", "4294967296"} {
		if _, err := ParseASNRange(bad); err == nil {
			t.Errorf("ParseASNRange(%q) accepted", bad)
		}
	}
}

// Every dimension given must match, any value within one; an empty scope
// matches everything.
func TestScopeMatches(t *testing.T) {
	x := Subject{Router: netip.MustParseAddr("192.0.2.1"), RouterName: "upe-1", VRF: "internet-mobile",
		RD: 0x0000_fde8_00000064, Peer: netip.MustParseAddr("10.20.0.5"), PeerASN: 64600, PeerGroups: []string{"dia"}}
	global := x
	global.VRF, global.RD = VRFGlobal, 0
	unnamed := x
	unnamed.VRF, unnamed.RD = "", 0x0000_fde8_0000012c
	// want lists the subjects that match, by index: 0 x, 1 global, 2 unnamed.
	subjects := []Subject{x, global, unnamed}
	all := []int{0, 1, 2}
	for _, tc := range []struct {
		name string
		c    Config
		want []int
	}{
		{"empty", Config{}, all},
		{"vrf name", Config{VRFs: []string{"internet-mobile"}}, []int{0}},
		{"vrf global", Config{VRFs: []string{"global"}}, []int{1}},
		{"vrf unnamed", Config{VRFs: []string{"unnamed"}}, []int{2}},
		{"vrf any of two", Config{VRFs: []string{"global", "unnamed"}}, []int{1, 2}},
		{"rd exact", Config{RDs: []string{"65000:300"}}, []int{2}},
		{"rd pattern", Config{RDs: []string{"65000:*"}}, []int{0, 2}},
		{"router sysName", Config{Routers: []string{"upe-*"}}, all},
		{"router miss", Config{Routers: []string{"pe-*"}}, nil},
		{"router CIDR", Config{Routers: []string{"192.0.2.0/24"}}, all},
		{"peer CIDR", Config{Peers: []string{"10.20.0.0/16"}}, all},
		{"peer miss", Config{Peers: []string{"10.30.0.5"}}, nil},
		{"asn range", Config{ASNs: []string{"64512-65534"}}, all},
		{"asn miss", Config{ASNs: []string{"65000"}}, nil},
		{"peer group", Config{PeerGroups: []string{"dia"}}, all},
		{"peer group miss", Config{PeerGroups: []string{"other"}}, nil},
		{"all dimensions", Config{Routers: []string{"upe-1"}, VRFs: []string{"internet-mobile"}, RDs: []string{"65000:100"},
			Peers: []string{"10.20.0.5"}, ASNs: []string{"64600"}, PeerGroups: []string{"dia"}}, []int{0}},
		{"one dimension fails", Config{VRFs: []string{"internet-mobile"}, ASNs: []string{"1"}}, nil},
	} {
		s, err := Parse(tc.c)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for i, sub := range subjects {
			want := slices.Contains(tc.want, i)
			if got := s.Matches(sub); got != want {
				t.Errorf("%s: Matches(vrf %q rd %s) = %v, want %v", tc.name, sub.VRF, types.FormatRD(sub.RD), got, want)
			}
		}
	}
	// A subject with no peer group never matches a peer-group scope.
	s, _ := Parse(Config{PeerGroups: []string{"dia"}})
	if nog := x; s.Matches(func() Subject { nog.PeerGroups = nil; return nog }()) {
		t.Error("peer-group scope matched a peer in no group")
	}
}

// A peer can be in several groups: a peer-group scope naming any one of
// them matches it, and one naming none of them does not.
func TestScopeMatchesAnyOfSeveralGroups(t *testing.T) {
	x := Subject{Peer: netip.MustParseAddr("10.20.0.5"), PeerGroups: []string{"dia", "vpn-default-only"}}
	for _, tc := range []struct {
		groups []string
		want   bool
	}{
		{[]string{"dia"}, true},
		{[]string{"vpn-default-only"}, true},
		{[]string{"other", "vpn-default-only"}, true},
		{[]string{"other"}, false},
	} {
		s, err := Parse(Config{PeerGroups: tc.groups})
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Matches(x); got != tc.want {
			t.Errorf("peer-groups %v: Matches(peer in dia and vpn-default-only) = %v, want %v", tc.groups, got, tc.want)
		}
	}
}

func TestParseErrorsNameTheDimension(t *testing.T) {
	for _, tc := range []struct {
		c    Config
		want string
	}{
		{Config{Routers: []string{"a b"}}, "routers:"},
		{Config{VRFs: []string{"a:b"}}, "vrfs:"},
		{Config{RDs: []string{"x"}}, "rds:"},
		{Config{Peers: []string{"x"}}, "peers:"},
		{Config{ASNs: []string{"x"}}, "asns:"},
		{Config{PeerGroups: []string{" "}}, "peer-groups:"},
	} {
		_, err := Parse(tc.c)
		if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("Parse(%+v) = %v, want an error starting %q", tc.c, err, tc.want)
		}
	}
}

func TestScopeHelpers(t *testing.T) {
	s, _ := Parse(Config{Routers: []string{"192.0.2.1"}, Peers: []string{"10.0.0.1"}})
	if s.NeedsRouterName() || s.NeedsVRF() || s.IsZero() {
		t.Errorf("address-only scope: NeedsRouterName %v NeedsVRF %v IsZero %v", s.NeedsRouterName(), s.NeedsVRF(), s.IsZero())
	}
	if a, ok := s.SinglePeer(); !ok || a != netip.MustParseAddr("10.0.0.1") {
		t.Errorf("SinglePeer = %v %v", a, ok)
	}
	s, _ = Parse(Config{Routers: []string{"pe-*"}, VRFs: []string{"global"}, Peers: []string{"10.0.0.0/8"}})
	if !s.NeedsRouterName() || !s.NeedsVRF() {
		t.Error("sysName and VRF scope does not need them")
	}
	if _, ok := s.SinglePeer(); ok {
		t.Error("a CIDR is not a single peer")
	}
	s, _ = Parse(Config{VRFs: []string{"global", "unnamed", "internet-mobile", "typo"}})
	err := s.CheckVRFs(func(n string) bool { return n == "internet-mobile" })
	if err == nil || !strings.Contains(err.Error(), `"typo"`) {
		t.Errorf("CheckVRFs = %v, want the unknown name", err)
	}
	for _, tc := range [][3]string{{"internet-mobile", "65000:100", "internet-mobile"}, {"", "65000:300", "65000:300"},
		{"global", "", "global"}, {"", "", "global"}} {
		if got := DisplayVRF(tc[0], tc[1]); got != tc[2] {
			t.Errorf("DisplayVRF(%q, %q) = %q, want %q", tc[0], tc[1], got, tc[2])
		}
	}
}
