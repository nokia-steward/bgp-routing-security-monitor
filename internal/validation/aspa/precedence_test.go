package aspa

import (
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// The ASPA procedure's sources, highest precedence first: aspa-peers by
// address, aspa-peers by ASN, the peer groups' neighbor-role, (the BGP
// Role, reserved), aspa-default-procedure. Each row removes the source
// above it.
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
			if got := sel.Select(tc.g, tc.addr, tc.asn); got != tc.want {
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

	// Nothing selects the reserved BGP Role source yet.
	for _, g := range []Group{{}, customers} {
		for _, asn := range []uint32{64500, 3356} {
			if s := sel.Select(g, other, asn); s.Source == types.ASPASourceBGPRole {
				t.Errorf("Select(%+v, AS%d) selected bgp-role", g, asn)
			}
		}
	}
}
