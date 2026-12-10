// Package peergroup resolves each BMP peer instance to its peer-groups
// entry: the first one, in config order, whose match accepts it. The
// result is the instance's validation profile.
package peergroup

import (
	"net/netip"
	"sync"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Profile is the validation settings for one peer instance's routes. The
// zero Profile, for a peer no group matches, changes nothing: every setting
// falls back to the global validation.* values.
type Profile struct {
	// Group is the matched peer group's name, "" for none.
	Group string
	// ROV and ASPA turn a check on or off for the group's routes; nil
	// keeps the global setting.
	ROV, ASPA *bool
	// NeighborRole picks the ASPA procedure, as in aspa-peers; "" leaves
	// it to aspa-peers and aspa-default-procedure.
	NeighborRole string
	// PrivateOriginAS, if not zero, is the AS a private origin is
	// validated as.
	PrivateOriginAS uint32
}

// ROVOn reports whether ROV runs for the profile's routes, global being
// validation.rov.
func (p Profile) ROVOn(global bool) bool {
	if p.ROV != nil {
		return *p.ROV
	}
	return global
}

// ASPAOn reports whether ASPA runs for the profile's routes, global being
// validation.aspa.
func (p Profile) ASPAOn(global bool) bool {
	if p.ASPA != nil {
		return *p.ASPA
	}
	return global
}

type group struct {
	match   scope.Scope
	profile Profile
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
// The peer-groups config is not reloaded at run time. A cached result
// goes stale only when what a match reads changes: a router's sysName,
// which can change the router's VRF names too. Invalidate drops a router's
// entries when its BMP Initiation arrives.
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
		m.groups = append(m.groups, group{match: sc, profile: Profile{
			Group:           c.Name,
			ROV:             c.ROV,
			ASPA:            c.ASPA,
			NeighborRole:    c.NeighborRole,
			PrivateOriginAS: c.PrivateOriginAS,
		}})
	}
	return m, nil
}

// Groups returns the configured group names, in config order.
func (m *Matcher) Groups() []string {
	if m == nil {
		return nil
	}
	out := make([]string, len(m.groups))
	for i, g := range m.groups {
		out[i] = g.profile.Group
	}
	return out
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
	for _, g := range m.groups {
		if g.match.Matches(x) {
			return g.profile
		}
	}
	return Profile{}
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
