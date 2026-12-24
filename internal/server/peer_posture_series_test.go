package server

import (
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/bmp"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// When a RIB's last route leaves a posture, that series reports 0.
func TestPeerPostureSeriesGoesToZero(t *testing.T) {
	s := newTestServer(t)
	peers := []bmp.Peer{{Router: routerA, Addr: rsPeer, ASN: 6695}}
	locRIB := func() map[string]int64 {
		out := map[string]int64{}
		for _, c := range s.peerRouteCounts(peers) {
			if c.RIB == "loc-rib" {
				out[c.Posture] = c.Count
			}
		}
		return out
	}
	r := routerRoute(routerA, "1.1.1.0/24")
	r.RIBType = types.LocRIB
	s.ingestRoute(r, 1, 1)
	if got := locRIB(); got["unverified"] != 1 {
		t.Fatalf("before the ROA: %v", got)
	}
	s.vrpStore.ReplaceAll([]types.VRP{{Prefix: r.Prefix, ASN: 13335, MaxLength: 24}}, 1, 1)
	s.ingestRoute(r, 1, 2)
	got := locRIB()
	if n, ok := got["unverified"]; !ok || n != 0 {
		t.Errorf("after the ROA: %v, want unverified reported as 0", got)
	}
}
