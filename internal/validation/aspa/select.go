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
	// Role is the neighbor-role of the peer-groups or aspa-peers entry
	// that set the procedure, "" for the default. Explain names it.
	Role string
	// Group is the peer group whose neighbor-role set the procedure, ""
	// when the procedure came from elsewhere.
	Group string
}

// Group is the peer group a route's peer matched, as the Selector needs
// it: its name and its neighbor-role ("" when the group sets none).
type Group struct {
	Name, Role string
}

// Selector picks the ASPA procedure for each route from its BMP peer: the
// neighbor-role of the peer's peer group, then an aspa-peers entry for the
// peer address, then one for the peer ASN, then aspa-default-procedure. Its maps are built once and only read afterwards.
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

// SelectIn returns the procedure for a route learned from the given peer,
// which matched peer group g (the zero Group for none). A group with a
// neighbor-role decides; otherwise Select does.
func (s *Selector) SelectIn(g Group, peerAddr netip.Addr, peerASN uint32) Selection {
	if s == nil {
		return Selection{}
	}
	if g.Role != "" {
		sel := roleSelection(g.Role, types.ASPASourcePeerGroup)
		sel.Group = g.Name
		return sel
	}
	return s.Select(peerAddr, peerASN)
}

// SelectASNIn is SelectIn for a route learned from a neighbor known by its
// AS alone (see SelectASN). The neighbor-AS check is never selected.
func (s *Selector) SelectASNIn(g Group, neighborASN uint32) Selection {
	if s == nil {
		return Selection{}
	}
	if g.Role != "" {
		sel := roleSelection(g.Role, types.ASPASourcePeerGroup)
		sel.Group = g.Name
		sel.NeighborCheck = false
		return sel
	}
	return s.SelectASN(neighborASN)
}

// Select returns the procedure for a route learned from the given peer,
// with no peer group (see SelectIn).
func (s *Selector) Select(peerAddr netip.Addr, peerASN uint32) Selection {
	if s == nil {
		return Selection{}
	}
	if sel, ok := s.byAddr[peerAddr.Unmap()]; ok {
		return sel
	}
	if sel, ok := s.byASN[peerASN]; ok {
		return sel
	}
	return s.def
}

// SelectASN returns the procedure for a route learned from a neighbor known
// by its AS alone: an aspa-peers entry for the ASN, then the default. A
// Loc-RIB route has no neighbor address (RFC 9069), only the first AS of
// its path. The neighbor-AS check is never selected: the neighbor AS is
// that first AS, so the check could not fail.
func (s *Selector) SelectASN(neighborASN uint32) Selection {
	if s == nil {
		return Selection{}
	}
	sel, ok := s.byASN[neighborASN]
	if !ok {
		sel = s.def
	}
	sel.NeighborCheck = false
	return sel
}
