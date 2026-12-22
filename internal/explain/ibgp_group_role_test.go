package explain

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/peergroup"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// raven explain says when a peer group's neighbor-role was not used for an
// iBGP peer, and why the neighbor-AS check did not run.
func TestExplainGroupRoleOnIBGPPeer(t *testing.T) {
	f := newFixture(t, "upstream", nil)
	m, err := peergroup.New([]config.PeerGroupConfig{{Name: "global-customers", NeighborRole: "customer"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.engine.SetPeerGroups(m)
	for _, tc := range []struct {
		name     string
		localASN uint32
		role     string // in Settings.NeighborRole.From
		check    string // in the ASPA neighbor-check reason
	}{
		{"ibgp", 65001, "does not apply to an iBGP peer", "iBGP peer"},
		{"local as unknown", 0, "peer group global-customers", "own AS is not known yet"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &types.Route{Router: edge, LocalASN: tc.localASN, PeerAddr: netip.MustParseAddr("10.0.0.9"), PeerASN: 65001,
				Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASPath: []uint32{64500, 64502}, RIBType: types.AdjRIBInPre}
			f.engine.ValidateRoute(r)
			e := f.b.Explain(r, "", evalAt)
			if !strings.Contains(e.Settings.NeighborRole.From, tc.role) {
				t.Errorf("neighbor-role from %q, want it to say %q", e.Settings.NeighborRole.From, tc.role)
			}
			var reason string
			for _, c := range e.Checks {
				if c.ASPA != nil {
					reason = c.ASPA.NeighborCheck.Reason
				}
			}
			if !strings.Contains(reason, tc.check) {
				t.Errorf("neighbor check %q, want it to say %q", reason, tc.check)
			}
		})
	}
}
