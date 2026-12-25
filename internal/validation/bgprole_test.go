package validation

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/peergroup"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/aspa"
)

// roleEngine is an Engine with the given default procedure, aspa-peers and
// peer groups, and one ASPA: AS64510's only provider is AS64500.
func roleEngine(t *testing.T, def string, peers []config.ASPAPeer, groups ...config.PeerGroupConfig) *Engine {
	t.Helper()
	aspas := store.NewASPAStore()
	aspas.AddProvider(64510, 64500)
	e := NewEngine(store.NewVRPStore(), aspas, aspa.NewSelector(def, peers), routetable.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	m, err := peergroup.New(groups, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.SetPeerGroups(m)
	return e
}

// roleRoute is a route from AS64500 for a prefix of AS64510, which goes
// through AS64511, not one of its providers: a leak on an upstream path, and
// a path the downstream procedure accepts as far as it can tell.
func roleRoute(role types.BGPRole) *types.Route {
	return &types.Route{
		Router: netip.MustParseAddr("10.0.0.1"), LocalASN: 65000, RIBType: types.AdjRIBInPre,
		PeerAddr: netip.MustParseAddr("10.0.0.2"), PeerASN: 64500, NeighborRole: role,
		Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASPath: []uint32{64500, 64511, 64510},
	}
}

// With aspa-default-procedure auto, a route is verified by its session's BGP
// Role: the one case that decides between Invalid and not is the provider.
func TestBGPRoleSelectsProcedure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		def     string
		role    types.BGPRole
		proc    types.ASPAProcedure
		source  types.ASPAProcedureSource
		invalid bool
	}{
		{"auto, provider", "auto", types.RoleProvider, types.ASPADownstream, types.ASPASourceBGPRole, false},
		{"auto, customer", "auto", types.RoleCustomer, types.ASPAUpstream, types.ASPASourceBGPRole, true},
		{"auto, peer", "auto", types.RolePeer, types.ASPAUpstream, types.ASPASourceBGPRole, true},
		{"auto, no role", "auto", types.RoleNone, types.ASPAUpstream, types.ASPASourceDefault, true},
		{"upstream, provider", "upstream", types.RoleProvider, types.ASPAUpstream, types.ASPASourceDefault, true},
		{"downstream, customer", "downstream", types.RoleCustomer, types.ASPADownstream, types.ASPASourceDefault, false},
	} {
		e := roleEngine(t, tc.def, nil)
		r := roleRoute(tc.role)
		e.ValidateRoute(r)
		if r.ASPA.Procedure != tc.proc || r.ASPA.ProcedureSource != tc.source || (r.ASPA.State == types.ASPAInvalid) != tc.invalid {
			t.Errorf("%s: %s %s, %s (%s); want %s %s, Invalid %t", tc.name, r.ASPA.Procedure, r.ASPA.ProcedureSource, r.ASPA.State, r.ASPA.Reason, tc.proc, tc.source, tc.invalid)
		}
	}
}

// The neighbor-AS check follows a BGP Role as it does a configured one: on
// for a neighbor that must be first in the AS_PATH, off for a route server
// and while the router's own AS is not known.
func TestBGPRoleNeighborCheck(t *testing.T) {
	for _, tc := range []struct {
		name     string
		role     types.BGPRole
		localASN uint32
		invalid  bool
	}{
		{"customer", types.RoleCustomer, 65000, true},
		{"rs-client", types.RoleRSClient, 65000, true},
		{"route server", types.RoleRS, 65000, false},
		{"customer, local AS not known", types.RoleCustomer, 0, false},
		{"no role", types.RoleNone, 65000, false},
	} {
		r := roleRoute(tc.role)
		r.LocalASN, r.ASPath = tc.localASN, []uint32{64499} // not AS64500, and no hop to fail
		roleEngine(t, "auto", nil).ValidateRoute(r)
		if got := r.ASPA.State == types.ASPAInvalid; got != tc.invalid {
			t.Errorf("%s: %s (%s), want Invalid %t", tc.name, r.ASPA.State, r.ASPA.Reason, tc.invalid)
		}
	}
}

// Verifications by BGP Role are counted under source bgp-role.
func TestBGPRoleCounted(t *testing.T) {
	before := aspaValidations(t, "downstream", "bgp-role", "Unknown")
	r := roleRoute(types.RoleProvider)
	roleEngine(t, "auto", nil).ValidateRoute(r)
	if got := aspaValidations(t, "downstream", "bgp-role", "Unknown") - before; got != 1 || r.ASPA.State != types.ASPAUnknown {
		t.Errorf("counted %v verifications (state %s), want 1 Unknown", got, r.ASPA.State)
	}
}

// A mismatch is a configured neighbor-role, from an aspa-peers entry or a
// peer group, that is not the negotiated one, whatever the default procedure.
func TestRoleMismatch(t *testing.T) {
	ref := types.NewPeerRef(netip.MustParseAddr("10.0.0.1"), 0, netip.MustParseAddr("10.0.0.2"))
	byAddr := []config.ASPAPeer{{Address: "10.0.0.2", NeighborRole: "customer"}}
	byASN := []config.ASPAPeer{{ASN: 64500, NeighborRole: "customer"}}
	group := config.PeerGroupConfig{Name: "customers", Match: scope.Config{Peers: []string{"10.0.0.0/24"}}, NeighborRole: "customer"}
	want := func(src types.ASPAProcedureSource, g string) *RoleMismatch {
		return &RoleMismatch{Configured: "customer", Source: src, Group: g, Negotiated: types.RoleProvider}
	}
	for _, def := range []string{"upstream", "downstream", "auto"} {
		for _, tc := range []struct {
			name       string
			peers      []config.ASPAPeer
			groups     []config.PeerGroupConfig
			negotiated types.BGPRole
			want       *RoleMismatch
		}{
			{"address entry", byAddr, nil, types.RoleProvider, want(types.ASPASourceConfigAddress, "")},
			{"asn entry", byASN, nil, types.RoleProvider, want(types.ASPASourceConfigASN, "")},
			{"peer group", nil, []config.PeerGroupConfig{group}, types.RoleProvider, want(types.ASPASourcePeerGroup, "customers")},
			{"same role", byAddr, nil, types.RoleCustomer, nil},
			{"nothing configured", nil, nil, types.RoleProvider, nil},
			{"nothing negotiated", byAddr, nil, types.RoleNone, nil},
			{"unusable role", byAddr, nil, types.RoleInvalid, nil},
		} {
			m, ok := roleEngine(t, def, tc.peers, tc.groups...).RoleMismatch(ref, 64500, tc.negotiated)
			if ok != (tc.want != nil) || (ok && m != *tc.want) {
				t.Errorf("default %s, %s: %+v, %t; want %+v", def, tc.name, m, ok, tc.want)
			}
		}
	}
}
