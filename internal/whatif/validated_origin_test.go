package whatif

import (
	"context"
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Two networks behind the same private AS are two origins, not one.
func TestRejectInvalidGroupsByValidatedOrigin(t *testing.T) {
	table := routetable.New()
	for prefix, as := range map[string]uint32{"192.0.2.0/24": 64496, "198.51.100.0/24": 64497} {
		table.Insert(&types.Route{
			Router: netip.MustParseAddr("192.0.2.1"), PeerAddr: netip.MustParseAddr("192.0.2.9"), PeerASN: as,
			Prefix: netip.MustParsePrefix(prefix), ASPath: []uint32{as, 65001}, RIBType: types.AdjRIBInPre,
			ROV: types.ROVResult{State: types.ROVInvalid, ValidatedOrigin: as}, SecurityPosture: types.PostureOriginInvalid,
		})
	}
	res, err := NewSimulator(table).SimulateRejectInvalid(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.AffectedOrigins != 2 {
		t.Errorf("affected origins = %d, want AS64496 and AS64497", res.AffectedOrigins)
	}
}
