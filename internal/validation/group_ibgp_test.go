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

// The documented global-customers group must not make iBGP routes Invalid,
// and must not fail every route on the neighbor-AS check while the router's
// own AS is not known (a route restored from a snapshot).
func TestGroupRoleOnIBGPSession(t *testing.T) {
	group := config.PeerGroupConfig{Name: "global-customers", Match: scope.Config{VRFs: []string{"global"}}, NeighborRole: "customer"}
	for _, tc := range []struct {
		name     string
		groups   []config.PeerGroupConfig
		localASN uint32
		peerASN  uint32
		invalid  bool
	}{
		{"ibgp, no group", nil, 65000, 65000, false},
		{"ibgp, group", []config.PeerGroupConfig{group}, 65000, 65000, false},
		{"ebgp customer, wrong first as", []config.PeerGroupConfig{group}, 65000, 64999, true},
		{"local as unknown, group", []config.PeerGroupConfig{group}, 0, 65000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := NewEngine(store.NewVRPStore(), store.NewASPAStore(), aspa.NewSelector("upstream", nil), routetable.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
			m, err := peergroup.New(tc.groups, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			e.SetPeerGroups(m)
			r := &types.Route{Router: netip.MustParseAddr("10.0.0.1"), LocalASN: tc.localASN, PeerAddr: netip.MustParseAddr("10.0.0.2"), PeerASN: tc.peerASN,
				Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASPath: []uint32{64500, 64502}, RIBType: types.AdjRIBInPre}
			e.ValidateRoute(r)
			t.Logf("aspa=%s posture=%s reason=%q", r.ASPA.State, r.SecurityPosture, r.ASPA.Reason)
			if got := r.ASPA.State == types.ASPAInvalid; got != tc.invalid {
				t.Errorf("ASPA %s, want Invalid: %t", r.ASPA.State, tc.invalid)
			}
		})
	}
}

// An explicit aspa-peers entry still applies to an iBGP peer.
func TestASPAPeersEntryOnIBGPSession(t *testing.T) {
	sel := aspa.NewSelector("upstream", []config.ASPAPeer{{Address: "10.0.0.2", NeighborRole: "customer"}})
	e := NewEngine(store.NewVRPStore(), store.NewASPAStore(), sel, routetable.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	r := &types.Route{Router: netip.MustParseAddr("10.0.0.1"), LocalASN: 65000, PeerAddr: netip.MustParseAddr("10.0.0.2"), PeerASN: 65000,
		Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASPath: []uint32{64500, 64502}, RIBType: types.AdjRIBInPre}
	e.ValidateRoute(r)
	if r.ASPA.State != types.ASPAInvalid {
		t.Errorf("ASPA %s, want Invalid from the explicit entry's neighbor-AS check (%s)", r.ASPA.State, r.ASPA.Reason)
	}
}
