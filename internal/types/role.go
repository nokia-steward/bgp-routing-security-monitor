package types

// BGPRole is a BGP Role (RFC 9234 §4.1) that one side of a BGP session
// announced in its OPEN, or the absence of one.
type BGPRole uint8

const (
	RoleNone BGPRole = iota // no BGP Role capability
	RoleProvider
	RoleRS
	RoleRSClient
	RoleCustomer
	RolePeer
	// RoleInvalid is a wrong length, an unassigned value, or two values.
	RoleInvalid
)

// BGPRoleFromCapability is the role a BGP Role capability value carries:
// the RFC 9234 §4.1 codes 0 to 4, RoleInvalid for an unassigned one.
func BGPRoleFromCapability(v uint8) BGPRole {
	if v > 4 {
		return RoleInvalid
	}
	return BGPRole(v + 1)
}

// String is the role in the words of an aspa-peers neighbor-role, "invalid",
// or "" for no role.
func (r BGPRole) String() string {
	switch r {
	case RoleProvider:
		return "provider"
	case RoleRS:
		return "rs"
	case RoleRSClient:
		return "rs-client"
	case RoleCustomer:
		return "customer"
	case RolePeer:
		return "peer"
	case RoleInvalid:
		return "invalid"
	}
	return ""
}

// ParseBGPRole is the role String names, RoleNone for any other string.
func ParseBGPRole(s string) BGPRole {
	for r := RoleProvider; r <= RoleInvalid; r++ {
		if r.String() == s {
			return r
		}
	}
	return RoleNone
}

// Counterpart is the role of the other side of a session on which one side
// is r: the pairs RFC 9234 §4.2 allows. RoleNone for no role or an invalid
// one.
func (r BGPRole) Counterpart() BGPRole {
	switch r {
	case RoleProvider:
		return RoleCustomer
	case RoleCustomer:
		return RoleProvider
	case RoleRS:
		return RoleRSClient
	case RoleRSClient:
		return RoleRS
	case RolePeer:
		return RolePeer
	}
	return RoleNone
}

// NeighborRole is the neighbor's role on a session on which the monitored
// router announced local and the neighbor remote, RoleNone when neither is a
// usable role.
//
// The router's own role decides: it is what the operator configured there.
// The neighbor's, which nothing then confirms, counts only when the router
// announced none; an unusable one of the router's gives RoleNone. On an
// Established session with both, they correspond (RFC 9234 §4.2 has the
// router reject any other pair), so the order matters only for a router that
// does not check them.
func NeighborRole(local, remote BGPRole) BGPRole {
	if local != RoleNone {
		return local.Counterpart()
	}
	if remote == RoleInvalid {
		return RoleNone
	}
	return remote
}

// ProcedureRole is the NeighborRole that may choose the ASPA procedure of the
// session's routes. It is RoleNone for a neighbor that is a provider by its
// own word alone: provider is the only role verified downstream, which accepts
// more paths, so a customer or peer could have its leaks accepted.
func ProcedureRole(local, remote BGPRole) BGPRole {
	if local == RoleNone && remote == RoleProvider {
		return RoleNone
	}
	return NeighborRole(local, remote)
}
