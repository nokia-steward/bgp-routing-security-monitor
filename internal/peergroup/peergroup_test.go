package peergroup

import (
	"net/netip"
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

// vrfNames names RD 65000:100 internet-mobile on every router.
func vrfNames(_ netip.Addr, rd uint64) string {
	switch rd {
	case 0:
		return scope.VRFGlobal
	case 65000<<32 | 100:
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

func TestFirstMatchWins(t *testing.T) {
	m := newMatcher(t, []config.PeerGroupConfig{
		{Name: "dia", Match: scope.Config{VRFs: []string{"global"}, Peers: []string{"10.20.0.0/16"}, ASNs: []string{"64512-65534"}},
			NeighborRole: "customer", PrivateOriginAS: 3215},
		{Name: "mobile", Match: scope.Config{VRFs: []string{"internet-mobile"}}, ROV: boolp(false), ASPA: boolp(false)},
		{Name: "catch-all"},
	}, nil)

	global := types.NewPeerRef(upe1, 0, ce)
	if p := m.ForPeer(global, 65001); p.Group != "dia" || p.NeighborRole != "customer" || p.PrivateOriginAS != 3215 {
		t.Errorf("CE in global, private ASN: %+v, want dia", p)
	}
	// Same address, public ASN: dia's asns don't match, so the catch-all.
	if p := m.ForPeer(global, 3356); p.Group != "catch-all" {
		t.Errorf("CE in global, public ASN: %+v, want catch-all", p)
	}
	// The same CE address in a VRF falls into another group.
	inVRF := types.NewPeerRef(upe1, 65000<<32|100, ce)
	if p := m.ForPeer(inVRF, 65001); p.Group != "mobile" || p.ROVOn(true) || p.ASPAOn(true) {
		t.Errorf("CE in internet-mobile: %+v, want mobile with ROV and ASPA off", p)
	}
}

func TestNoMatchFallsBack(t *testing.T) {
	m := newMatcher(t, []config.PeerGroupConfig{
		{Name: "dia", Match: scope.Config{Peers: []string{"10.20.0.0/16"}}, ROV: boolp(false)},
	}, nil)
	p := m.ForPeer(types.NewPeerRef(upe1, 0, netip.MustParseAddr("192.0.2.1")), 3356)
	if p != (Profile{}) {
		t.Errorf("unmatched peer: %+v, want the zero Profile", p)
	}
	if !p.ROVOn(true) || p.ROVOn(false) || !p.ASPAOn(true) || p.ASPAOn(false) {
		t.Error("the zero Profile must keep the global settings")
	}
	// A group may turn a check on that is off globally.
	on := Profile{ROV: boolp(true)}
	if !on.ROVOn(false) {
		t.Error("rov: true with validation.rov false: want ROV on")
	}
}

func TestNilMatcher(t *testing.T) {
	var m *Matcher
	if p := m.ForPeer(types.NewPeerRef(upe1, 0, ce), 1); p != (Profile{}) {
		t.Errorf("nil Matcher ForPeer = %+v", p)
	}
	if p := m.ForLocRIB(upe1, 0, 1); p != (Profile{}) {
		t.Errorf("nil Matcher ForLocRIB = %+v", p)
	}
	m.Invalidate(upe1) // must not panic
	if m.Groups() != nil {
		t.Error("nil Matcher Groups, want nil")
	}
	if got, err := New(nil, nil, nil); got != nil || err != nil {
		t.Errorf("New(no groups) = %v, %v, want nil, nil", got, err)
	}
}

// Loc-RIB routes match on router, VRF and the neighbor AS from the path;
// a group that lists peers never matches them.
func TestLocRIB(t *testing.T) {
	m := newMatcher(t, []config.PeerGroupConfig{
		{Name: "by-peer", Match: scope.Config{Peers: []string{"0.0.0.0/0", "::/0"}}},
		{Name: "transit", Match: scope.Config{VRFs: []string{"global"}, ASNs: []string{"3356", "2914"}}, NeighborRole: "provider"},
	}, nil)
	if p := m.ForLocRIB(upe1, 0, 2914); p.Group != "transit" {
		t.Errorf("Loc-RIB via 2914: %+v, want transit", p)
	}
	if p := m.ForLocRIB(upe1, 0, 64500); p.Group != "" {
		t.Errorf("Loc-RIB via 64500: %+v, want no group", p)
	}
	if p := m.ForLocRIB(upe1, 65000<<32|100, 2914); p.Group != "" {
		t.Errorf("Loc-RIB in internet-mobile via 2914: %+v, want no group", p)
	}
}

// IPv4-mapped peer and router addresses match as plain IPv4.
func TestMappedAddresses(t *testing.T) {
	m := newMatcher(t, []config.PeerGroupConfig{
		{Name: "dia", Match: scope.Config{Routers: []string{"10.0.0.1"}, Peers: []string{"10.20.0.0/16"}}},
	}, nil)
	ref := types.PeerRef{Router: netip.MustParseAddr("::ffff:10.0.0.1"), Addr: netip.MustParseAddr("::ffff:10.20.1.1")}
	if p := m.ForPeer(ref, 1); p.Group != "dia" {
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
	if p := m.ForPeer(ref, 1); p.Group != "" {
		t.Fatalf("before Initiation: %+v, want no group", p)
	}
	names[upe2] = "upe-jed-1"
	if p := m.ForPeer(ref, 1); p.Group != "" {
		t.Errorf("cached before Initiation: %+v, want still no group", p)
	}
	m.Invalidate(netip.MustParseAddr("::ffff:10.0.0.2"))
	if p := m.ForPeer(ref, 1); p.Group != "upe" {
		t.Errorf("after Invalidate: %+v, want upe", p)
	}
}

func TestGroups(t *testing.T) {
	m := newMatcher(t, []config.PeerGroupConfig{{Name: "a"}, {Name: "b"}}, nil)
	if g := m.Groups(); len(g) != 2 || g[0] != "a" || g[1] != "b" {
		t.Errorf("Groups = %v", g)
	}
}
