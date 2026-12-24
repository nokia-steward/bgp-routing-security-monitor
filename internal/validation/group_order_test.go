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

// What the order of the two groups does to an ordinary transit route.
func TestGroupOrderOnTransitRoute(t *testing.T) {
	customers := config.PeerGroupConfig{Name: "global-customers", Match: scope.Config{VRFs: []string{"global"}}, NeighborRole: "customer"}
	transit := config.PeerGroupConfig{Name: "transit", Match: scope.Config{VRFs: []string{"global"}, Peers: []string{"192.0.2.1"}}, NeighborRole: "provider", ROV: boolp(true)}
	aspas := store.NewASPAStore()
	aspas.AddProvider(64502, 64501) // the origin's provider
	aspas.AddProvider(64501, 64510) // AS64501 has a provider, not AS64500
	for _, tc := range []struct {
		name   string
		groups []config.PeerGroupConfig
		aspa   types.ASPAState
	}{
		{"broad group first", []config.PeerGroupConfig{customers, transit}, types.ASPAInvalid},
		{"specific group first", []config.PeerGroupConfig{transit, customers}, types.ASPAValid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := NewEngine(store.NewVRPStore(), aspas, aspa.NewSelector("upstream", nil), routetable.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
			m, err := peergroup.New(tc.groups, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			e.SetPeerGroups(m)
			r := &types.Route{Router: netip.MustParseAddr("10.0.0.1"), PeerAddr: netip.MustParseAddr("192.0.2.1"), PeerASN: 64500,
				Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASPath: []uint32{64500, 64501, 64502}, RIBType: types.AdjRIBInPre}
			e.ValidateRoute(r)
			t.Logf("procedure=%s aspa=%s posture=%s warnings=%d", r.ASPA.Procedure, r.ASPA.State, r.SecurityPosture, len(peergroup.Warnings(tc.groups)))
			if r.ASPA.State != tc.aspa {
				t.Errorf("ASPA %s, want %s", r.ASPA.State, tc.aspa)
			}
		})
	}
}
