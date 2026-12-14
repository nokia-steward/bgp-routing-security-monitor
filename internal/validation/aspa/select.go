package aspa

import (
	"net/netip"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Selection is the verification procedure chosen for a route.
type Selection struct {
	Procedure types.ASPAProcedure
	Source    types.ASPAProcedureSource
	// NeighborCheck applies the neighbor-AS check (draft §5.4/§5.5 step 2).
	// Only set when the neighbor's role is configured and is not a route
	// server, whose clients' ASes lead the AS_PATH instead of its own.
	NeighborCheck bool
	// Role is the neighbor-role of the aspa-peers or peer-groups entry that
	// set the procedure, "" for the default. Explain names it.
	Role string
	// Group is the peer group whose neighbor-role set the procedure
	// (Source ASPASourcePeerGroup), "" otherwise. Explain names it.
	Group string
}

// Group is a route's peer group neighbor-role as the Selector needs it: the
// role and the group that supplied it (peergroup.Role), both "" for none.
type Group struct {
	Name, Role string
}

// Selector picks the ASPA procedure for each route from its BMP peer,
// highest precedence first:
//
//  1. an aspa-peers entry for the peer address (config-address);
//  2. an aspa-peers entry for the peer ASN (config-asn);
//  3. the neighbor-role of the peer's peer groups (peer-group);
//  4. the neighbor's BGP Role (bgp-role): reserved, not implemented yet;
//  5. aspa-default-procedure (default).
//
// aspa-peers names single peers, so it overrides a peer group, which may
// cover a whole VRF. Its maps are built once and only read afterwards.
type Selector struct {
	byAddr map[netip.Addr]Selection
	byASN  map[uint32]Selection
	def    Selection
	// defName is aspa-default-procedure as configured: "upstream",
	// "downstream", "auto" or "" (unset), which def does not tell apart.
	defName string
}

// DefaultSetting returns aspa-default-procedure as configured: "upstream",
// "downstream", "auto", or "" when it is not set. Explain says which, since
// "auto" and an unset value both select upstream today.
func (s *Selector) DefaultSetting() string {
	if s == nil {
		return ""
	}
	return s.defName
}

// NewSelector builds a Selector from config that has passed config
// validation. "auto" (and an unset default) select upstream: nothing supplies
// BGP Roles yet.
func NewSelector(defaultProcedure string, peers []config.ASPAPeer) *Selector {
	s := &Selector{
		byAddr:  make(map[netip.Addr]Selection),
		byASN:   make(map[uint32]Selection),
		def:     Selection{Procedure: types.ASPAUpstream, Source: types.ASPASourceDefault},
		defName: defaultProcedure,
	}
	if defaultProcedure == "downstream" {
		s.def.Procedure = types.ASPADownstream
	}
	for _, p := range peers {
		if p.ASN != 0 {
			s.byASN[p.ASN] = roleSelection(p.NeighborRole, types.ASPASourceConfigASN)
			continue
		}
		if a, err := p.ParsedAddress(); err == nil {
			s.byAddr[a] = roleSelection(p.NeighborRole, types.ASPASourceConfigAddress)
		}
	}
	return s
}

// roleSelection is the selection a configured neighbor role gives:
// downstream for a provider, upstream for every other role, and the
// neighbor-AS check unless the neighbor is a route server.
func roleSelection(role string, src types.ASPAProcedureSource) Selection {
	sel := Selection{
		Procedure:     types.ASPAUpstream,
		Source:        src,
		NeighborCheck: role != "rs",
		Role:          role,
	}
	if role == "provider" {
		sel.Procedure = types.ASPADownstream
	}
	return sel
}

// Select returns the procedure for a route learned from the given peer,
// whose peer groups set neighbor-role g (the zero Group for none).
func (s *Selector) Select(g Group, peerAddr netip.Addr, peerASN uint32) Selection {
	if s == nil {
		return Selection{}
	}
	if sel, ok := s.byAddr[peerAddr.Unmap()]; ok {
		return sel
	}
	if sel, ok := s.byASN[peerASN]; ok {
		return sel
	}
	return s.fallback(g)
}

// SelectASN returns the procedure for a route learned from a neighbor known
// by its AS alone: an aspa-peers entry for the ASN, then the peer groups'
// neighbor-role g, then the default. A Loc-RIB route has no neighbor
// address (RFC 9069), only the first AS of its path. The neighbor-AS check
// is never selected: the neighbor AS is that first AS, so the check could
// not fail.
func (s *Selector) SelectASN(g Group, neighborASN uint32) Selection {
	if s == nil {
		return Selection{}
	}
	sel, ok := s.byASN[neighborASN]
	if !ok {
		sel = s.fallback(g)
	}
	sel.NeighborCheck = false
	return sel
}

// fallback is the selection when no aspa-peers entry names the peer: the
// peer groups' neighbor-role, else the default. The neighbor's BGP Role
// (types.ASPASourceBGPRole) will go between the two.
func (s *Selector) fallback(g Group) Selection {
	if g.Role != "" {
		sel := roleSelection(g.Role, types.ASPASourcePeerGroup)
		sel.Group = g.Name
		return sel
	}
	return s.def
}
