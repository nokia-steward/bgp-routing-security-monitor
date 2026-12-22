package validation

import (
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// An eBGP Adj-RIB-Out post-policy path is the announced path: a private AS
// still in it is what the neighbor sees, so it is validated as it is.
func TestPrivateOriginAdjRIBOut(t *testing.T) {
	const local = 64500
	for _, tc := range []struct {
		name     string
		rib      types.RIBType
		localASN uint32
		peerASN  uint32
		path     []uint32
		want     types.ROVState
	}{
		{"received from the customer", types.AdjRIBInPre, local, 65001, []uint32{65001}, types.ROVValid},
		{"sent to transit, private as left in", types.AdjRIBOutPost, local, 64501, []uint32{local, 65001}, types.ROVInvalid},
		{"sent to transit, private as removed", types.AdjRIBOutPost, local, 64501, []uint32{local}, types.ROVValid},
		{"sent over ibgp", types.AdjRIBOutPost, local, local, []uint32{65001}, types.ROVValid},
		// Not known to be eBGP: substituted, rather than a false Invalid for iBGP.
		{"local as unknown", types.AdjRIBOutPost, 0, local, []uint32{65001}, types.ROVValid},
	} {
		for _, mode := range []string{config.PrivateOriginNearestPublic, config.PrivateOriginAllPrivate} {
			e, _ := privateOriginEngine(t, mode)
			r := poRoute(seq(tc.path...))
			r.RIBType, r.PeerASN, r.LocalASN, r.PeerAddr = tc.rib, tc.peerASN, tc.localASN, netip.MustParseAddr("10.0.0.1")
			e.ValidateRoute(r)
			if r.ROV.State != tc.want {
				t.Errorf("%s, %s: path %v ROV %s, want %s (%s)", tc.name, mode, tc.path, r.ROV.State, tc.want, r.ROV.Reason)
			}
		}
	}
}
