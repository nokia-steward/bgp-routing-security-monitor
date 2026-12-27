package aspa

import (
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// The ASPA procedure's sources, highest precedence first: aspa-peers by
// address, aspa-peers by ASN, the peer groups' neighbor-role,
// aspa-default-procedure. Each row removes the source above it. The peer has
// a BGP Role in every row, which only "auto" uses (TestSelectorBGPRole).
func TestSelectorPrecedence(t *testing.T) {
	transit := netip.MustParseAddr("192.0.2.1") // the transit provider's session
	other := netip.MustParseAddr("192.0.2.2")
	sel := NewSelector("downstream", []config.ASPAPeer{
		{Address: transit.String(), NeighborRole: "provider"},
		{ASN: 64500, NeighborRole: "peer"},
	})
	customers := Group{Name: "global-customers", Role: "customer"} // match: {vrfs: [global]}

	for _, tc := range []struct {
		name  string
		g     Group
		addr  netip.Addr
		asn   uint32
		want  Selection
		asnOK bool // SelectASN (Loc-RIB) gives the same, without the address
	}{
		// Antoine's transit example (#154 review): the transit provider is
		// in the global VRF, which a customer group covers; its aspa-peers
		// address entry wins: provider, so downstream.
		{"address entry beats a VRF-wide group", customers, transit, 64500,
			Selection{types.ASPADownstream, types.ASPASourceConfigAddress, true, "provider", ""}, false},
		{"asn entry beats a group", customers, other, 64500,
			Selection{types.ASPAUpstream, types.ASPASourceConfigASN, true, "peer", ""}, true},
		{"group beats the default", customers, other, 3356,
			Selection{types.ASPAUpstream, types.ASPASourcePeerGroup, true, "customer", "global-customers"}, true},
		{"default without a group role", Group{}, other, 3356,
			Selection{types.ASPADownstream, types.ASPASourceDefault, false, "", ""}, true},
		{"a group as provider", Group{Name: "upstreams", Role: "provider"}, other, 3356,
			Selection{types.ASPADownstream, types.ASPASourcePeerGroup, true, "provider", "upstreams"}, true},
		{"a group as route server", Group{Name: "ixp", Role: "rs"}, other, 3356,
			Selection{types.ASPAUpstream, types.ASPASourcePeerGroup, false, "rs", "ixp"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sel.Select(tc.g, types.RoleRSClient, tc.addr, tc.asn); got != tc.want {
				t.Errorf("Select = %+v, want %+v", got, tc.want)
			}
			if !tc.asnOK {
				return
			}
			want := tc.want
			want.NeighborCheck = false // Loc-RIB: the neighbor is the path's first AS
			if got := sel.SelectASN(tc.g, tc.asn); got != want {
				t.Errorf("SelectASN = %+v, want %+v", got, want)
			}
		})
	}
}

// With aspa-default-procedure auto, the session's BGP Role picks the
// procedure where no explicit config does; without a role, auto is upstream.
func TestSelectorBGPRole(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	peers := []config.ASPAPeer{{Address: addr.String(), NeighborRole: "customer"}, {ASN: 64500, NeighborRole: "peer"}}
	other := netip.MustParseAddr("192.0.2.2")
	def := Selection{Procedure: types.ASPAUpstream, Source: types.ASPASourceDefault}

	auto := NewSelector("auto", peers)
	for _, tc := range []struct {
		name string
		g    Group
		role types.BGPRole
		addr netip.Addr
		asn  uint32
		want Selection
	}{
		{"address entry beats the role", Group{}, types.RoleProvider, addr, 64500,
			Selection{types.ASPAUpstream, types.ASPASourceConfigAddress, true, "customer", ""}},
		{"asn entry beats the role", Group{}, types.RoleProvider, other, 64500,
			Selection{types.ASPAUpstream, types.ASPASourceConfigASN, true, "peer", ""}},
		{"group beats the role", Group{Name: "g", Role: "customer"}, types.RoleProvider, other, 3356,
			Selection{types.ASPAUpstream, types.ASPASourcePeerGroup, true, "customer", "g"}},
		{"provider", Group{}, types.RoleProvider, other, 3356,
			Selection{types.ASPADownstream, types.ASPASourceBGPRole, true, "provider", ""}},
		{"customer", Group{}, types.RoleCustomer, other, 3356,
			Selection{types.ASPAUpstream, types.ASPASourceBGPRole, true, "customer", ""}},
		{"peer", Group{}, types.RolePeer, other, 3356,
			Selection{types.ASPAUpstream, types.ASPASourceBGPRole, true, "peer", ""}},
		{"rs-client", Group{}, types.RoleRSClient, other, 3356,
			Selection{types.ASPAUpstream, types.ASPASourceBGPRole, true, "rs-client", ""}},
		{"rs, without the neighbor-AS check", Group{}, types.RoleRS, other, 3356,
			Selection{types.ASPAUpstream, types.ASPASourceBGPRole, false, "rs", ""}},
		{"no role", Group{}, types.RoleNone, other, 3356, def},
		{"an invalid role is not used", Group{}, types.RoleInvalid, other, 3356, def},
	} {
		if got := auto.Select(tc.g, tc.role, tc.addr, tc.asn); got != tc.want {
			t.Errorf("%s: Select = %+v, want %+v", tc.name, got, tc.want)
		}
	}
	if got := auto.SelectASN(Group{}, 3356); got != def {
		t.Errorf("SelectASN (a Loc-RIB route has no session) = %+v, want %+v", got, def)
	}

	// Any other default ignores the role.
	for name, proc := range map[string]types.ASPAProcedure{"": types.ASPAUpstream, "upstream": types.ASPAUpstream, "downstream": types.ASPADownstream} {
		for role := types.RoleNone; role <= types.RoleInvalid; role++ {
			got := NewSelector(name, nil).Select(Group{}, role, other, 3356)
			if want := (Selection{Procedure: proc, Source: types.ASPASourceDefault}); got != want {
				t.Errorf("default %q, role %q: Select = %+v, want %+v", name, role, got, want)
			}
		}
	}
}
