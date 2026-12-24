package validation

import (
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/aspa"
)

// RoleMismatch is a peer whose configured neighbor-role is not the one its
// session's BGP Roles give. One of the two is wrong, and the ASPA procedure
// follows the configured one.
type RoleMismatch struct {
	// Configured is the neighbor-role of the aspa-peers entry or peer group
	// Source says, Group the group's name.
	Configured string
	Source     types.ASPAProcedureSource
	Group      string
	Negotiated types.BGPRole
}

// RoleMismatch compares the neighbor-role config gives the peer ref, of AS
// peerASN, with negotiated, its role by the session's BGP Roles. It reports
// false when they agree or either gives none. It does not depend on
// aspa-default-procedure.
func (e *Engine) RoleMismatch(ref types.PeerRef, peerASN uint32, negotiated types.BGPRole) (RoleMismatch, bool) {
	if negotiated == types.RoleNone || negotiated == types.RoleInvalid {
		return RoleMismatch{}, false
	}
	g := e.groups.ForPeer(ref, peerASN).NeighborRole
	sel := e.aspaSelector.Select(aspa.Group{Name: g.Group, Role: g.Role}, types.RoleNone, ref.Addr, peerASN)
	if sel.Role == "" || sel.Role == negotiated.String() {
		return RoleMismatch{}, false
	}
	return RoleMismatch{Configured: sel.Role, Source: sel.Source, Group: sel.Group, Negotiated: negotiated}, true
}
