package types

import "testing"

// The neighbor's role comes from the router's own role, and from the
// neighbor's only when the router announced none. On the pairs RFC 9234
// §4.2 allows, both give the same.
func TestNeighborRole(t *testing.T) {
	for _, tc := range []struct{ local, remote, want BGPRole }{
		// Both sides, as RFC 9234 §4.2 requires.
		{RoleCustomer, RoleProvider, RoleProvider},
		{RoleProvider, RoleCustomer, RoleCustomer},
		{RolePeer, RolePeer, RolePeer},
		{RoleRSClient, RoleRS, RoleRS},
		{RoleRS, RoleRSClient, RoleRSClient},
		// Only the router.
		{RoleCustomer, RoleNone, RoleProvider},
		{RoleProvider, RoleNone, RoleCustomer},
		{RolePeer, RoleNone, RolePeer},
		{RoleRSClient, RoleNone, RoleRS},
		{RoleRS, RoleNone, RoleRSClient},
		// Only the neighbor.
		{RoleNone, RoleProvider, RoleProvider},
		{RoleNone, RoleCustomer, RoleCustomer},
		{RoleNone, RolePeer, RolePeer},
		{RoleNone, RoleRS, RoleRS},
		{RoleNone, RoleRSClient, RoleRSClient},
		// Neither, or nothing usable.
		{RoleNone, RoleNone, RoleNone},
		{RoleInvalid, RoleNone, RoleNone},
		{RoleNone, RoleInvalid, RoleNone},
		{RoleInvalid, RoleInvalid, RoleNone},
		{RoleCustomer, RoleInvalid, RoleProvider},
		// The router announced a role, if an unusable one: the neighbor's
		// claim does not replace it.
		{RoleInvalid, RoleProvider, RoleNone},
		// Two roles that do not correspond: the neighbor cannot make itself
		// a provider, which downstream verification trusts more.
		{RoleProvider, RoleProvider, RoleCustomer},
		{RolePeer, RoleProvider, RolePeer},
	} {
		if got := NeighborRole(tc.local, tc.remote); got != tc.want {
			t.Errorf("NeighborRole(local %q, remote %q) = %q, want %q", tc.local, tc.remote, got, tc.want)
		}
	}
}

// Only a provider by the neighbor's word alone does not choose the procedure:
// the router's own role, and every other claim, does.
func TestProcedureRole(t *testing.T) {
	for local := RoleNone; local <= RoleInvalid; local++ {
		for remote := RoleNone; remote <= RoleInvalid; remote++ {
			want := NeighborRole(local, remote)
			if local == RoleNone && remote == RoleProvider {
				want = RoleNone
			}
			got := ProcedureRole(local, remote)
			if got != want {
				t.Errorf("ProcedureRole(local %q, remote %q) = %q, want %q", local, remote, got, want)
			}
			if got == RoleProvider && local != RoleCustomer {
				t.Errorf("ProcedureRole(local %q, remote %q) is provider, without the router's word", local, remote)
			}
		}
	}
}

func TestParseBGPRole(t *testing.T) {
	for r := RoleNone; r <= RoleInvalid; r++ {
		if got := ParseBGPRole(r.String()); got != r {
			t.Errorf("ParseBGPRole(%q) = %d, want %d", r.String(), got, r)
		}
	}
	if got := ParseBGPRole("a role of a later release"); got != RoleNone {
		t.Errorf("unknown role parsed as %q", got)
	}
}
