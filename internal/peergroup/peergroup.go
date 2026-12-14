// Package peergroup resolves each BMP peer instance's validation settings
// from the peer-groups config.
//
// A peer is matched against every group, in config order. Each setting is
// taken from the first matching group that sets it; a setting no matching
// group sets is left unset, and validation.* (or, for the ASPA procedure,
// aspa-peers and aspa-default-procedure) decides it. So two groups can
// each supply part of a peer's settings: one turning ROV off for a VRF,
// a later one setting the neighbor-role of some peers in it.
package peergroup

import (
	"net/netip"
	"sync"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Switch is an on/off setting as the peer groups resolve it: Set when a
// matching group sets it, On its value, Group the group that supplied it.
type Switch struct {
	Set, On bool
	Group   string
}

// Resolve returns the setting's value, global when no group set it, and
// where it came from: the group's name, or "" for the global setting.
func (s Switch) Resolve(global bool) (on bool, group string) {
	if s.Set {
		return s.On, s.Group
	}
	return global, ""
}

// Role is the neighbor-role as the peer groups resolve it: "" when no
// matching group sets one.
type Role struct {
	Role  string
	Group string // the group that supplied it
}

// Profile is the peer groups' resolution for one peer instance: the groups
// it matched and, per setting, the value and the group that supplied it.
// The zero Profile (no group matched, or no peer groups) sets nothing.
// Engine, API and explain all read it.
//
// A new setting is a field here, a field of group, and a line in New and
// in resolve: each setting resolves on its own.
type Profile struct {
	// Groups are the groups the peer matched, in config order, whether or
	// not each supplied a setting.
	Groups []string
	ROV    Switch
	ASPA   Switch
	// NeighborRole picks the ASPA procedure where no aspa-peers entry
	// names the peer (see aspa.Selector).
	NeighborRole Role
	// PrivateOriginAS and PrivateOriginMode decide the AS a route with a
	// private origin is validated as (see validation's private-origin
	// substitution). They resolve independently: a broad group may set
	// the mode, a narrower one the AS.
	PrivateOriginAS   ASN
	PrivateOriginMode Mode
}

// ASN is private-origin-as as the peer groups resolve it: 0 when no
// matching group sets it.
type ASN struct {
	AS    uint32
	Group string // the group that supplied it
}

// Mode is private-origin-mode as the peer groups resolve it: "" when no
// matching group sets it (nearest-public then applies).
type Mode struct {
	Mode  string
	Group string // the group that supplied it
}

type group struct {
	name              string
	match             scope.Scope
	rov, aspa         *bool
	neighborRole      string
	privateOriginAS   uint32
	privateOriginMode string
}

// key is one cached resolution: a peer instance and its peer ASN, or, for
// Loc-RIB, an instance (ref.Addr invalid) and a route's neighbor AS.
type key struct {
	ref types.PeerRef
	asn uint32
}

// Matcher resolves peer instances to profiles and caches the results. A
// nil *Matcher is valid and matches nothing.
//
// The peer-groups config is not reloaded at run time. A cached result goes
// stale only when what a match reads changes: a router's sysName, which can
// change the router's VRF names too. Invalidate drops a router's entries
// when its BMP Initiation arrives.
type Matcher struct {
	groups []group
	// vrfName names an instance's VRF: a configured name, global, or ""
	// for unnamed (vrf.Resolver.Name).
	vrfName func(router netip.Addr, rd uint64) string
	// routerName returns a router's BMP sysName, "" if not known.
	routerName    func(netip.Addr) string
	needsSysNames bool

	mu    sync.RWMutex
	cache map[key]Profile
	// gen counts Invalidate calls, so that a profile resolved from a
	// sysName or VRF name read before one is not cached after it.
	gen uint64
}

// New builds a Matcher from config that has passed config validation.
// vrfName and routerName may be nil when no group matches on VRFs or
// sysNames; a nil vrfName names distinguisher 0 global and every other
// one unnamed. With no groups, New returns nil.
func New(cfgs []config.PeerGroupConfig, vrfName func(netip.Addr, uint64) string, routerName func(netip.Addr) string) (*Matcher, error) {
	if len(cfgs) == 0 {
		return nil, nil
	}
	m := &Matcher{vrfName: vrfName, routerName: routerName, cache: map[key]Profile{}}
	for _, c := range cfgs {
		sc, err := scope.Parse(c.Match)
		if err != nil {
			return nil, err
		}
		if sc.NeedsRouterName() {
			m.needsSysNames = true
		}
		m.groups = append(m.groups, group{name: c.Name, match: sc, rov: c.ROV, aspa: c.ASPA, neighborRole: c.NeighborRole,
			privateOriginAS: c.PrivateOriginAS, privateOriginMode: c.PrivateOriginMode})
	}
	return m, nil
}

// TurnsASPAOn reports whether some group sets aspa: true, so that ASPA
// runs for its peers even with validation.aspa false.
func (m *Matcher) TurnsASPAOn() bool {
	if m == nil {
		return false
	}
	for _, g := range m.groups {
		if g.aspa != nil && *g.aspa {
			return true
		}
	}
	return false
}

// ForPeer returns the profile of the peer instance ref with AS peerASN.
func (m *Matcher) ForPeer(ref types.PeerRef, peerASN uint32) Profile {
	if m == nil {
		return Profile{}
	}
	return m.lookup(key{types.NewPeerRef(ref.Router, ref.Distinguisher, ref.Addr), peerASN})
}

// ForLocRIB returns the profile of a Loc-RIB route on router's instance
// rd whose neighbor AS is neighborASN (the first AS of its path, the
// router's own AS removed). A Loc-RIB route has no neighbor address (RFC
// 9069), so a group whose match lists peers never matches it.
func (m *Matcher) ForLocRIB(router netip.Addr, rd uint64, neighborASN uint32) Profile {
	if m == nil {
		return Profile{}
	}
	return m.lookup(key{types.PeerRef{Router: router.Unmap(), Distinguisher: rd}, neighborASN})
}

func (m *Matcher) lookup(k key) Profile {
	m.mu.RLock()
	p, ok := m.cache[k]
	gen := m.gen
	m.mu.RUnlock()
	if ok {
		return p
	}
	p = m.resolve(k)
	m.mu.Lock()
	if m.gen == gen {
		m.cache[k] = p
	}
	m.mu.Unlock()
	return p
}

func (m *Matcher) resolve(k key) Profile {
	x := scope.Subject{
		Router:  k.ref.Router,
		RD:      k.ref.Distinguisher,
		Peer:    k.ref.Addr,
		PeerASN: k.asn,
	}
	if m.needsSysNames && m.routerName != nil {
		x.RouterName = m.routerName(k.ref.Router)
	}
	switch {
	case m.vrfName != nil:
		x.VRF = m.vrfName(k.ref.Router, k.ref.Distinguisher)
	case k.ref.Distinguisher == 0:
		x.VRF = scope.VRFGlobal
	}
	var p Profile
	for _, g := range m.groups {
		if !g.match.Matches(x) {
			continue
		}
		p.Groups = append(p.Groups, g.name)
		// Each setting from the first matching group that sets it.
		if !p.ROV.Set && g.rov != nil {
			p.ROV = Switch{Set: true, On: *g.rov, Group: g.name}
		}
		if !p.ASPA.Set && g.aspa != nil {
			p.ASPA = Switch{Set: true, On: *g.aspa, Group: g.name}
		}
		if p.NeighborRole.Role == "" && g.neighborRole != "" {
			p.NeighborRole = Role{Role: g.neighborRole, Group: g.name}
		}
		if p.PrivateOriginAS.AS == 0 && g.privateOriginAS != 0 {
			p.PrivateOriginAS = ASN{AS: g.privateOriginAS, Group: g.name}
		}
		if p.PrivateOriginMode.Mode == "" && g.privateOriginMode != "" {
			p.PrivateOriginMode = Mode{Mode: g.privateOriginMode, Group: g.name}
		}
	}
	return p
}

// Invalidate drops router's cached profiles: its sysName, and with it its
// VRF names, may have changed. Call it after the VRF resolver's own
// Invalidate, when a router's BMP Initiation arrives.
func (m *Matcher) Invalidate(router netip.Addr) {
	if m == nil {
		return
	}
	router = router.Unmap()
	m.mu.Lock()
	m.gen++
	for k := range m.cache {
		if k.ref.Router == router {
			delete(m.cache, k)
		}
	}
	m.mu.Unlock()
}
