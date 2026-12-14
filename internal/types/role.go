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
