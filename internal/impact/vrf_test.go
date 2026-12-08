package impact

import (
	"net/netip"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

var edgeTime = time.Unix(1_800_000_000, 0)

func deltas(u *store.Update) []*store.Delta { return []*store.Delta{{Update: u}} }

const (
	rdMobile  = 0x0000_fde8_00000064 // 65000:100: names says internet-mobile
	rdOther   = 0x0000_fde8_000000c8 // 65000:200: names says internet-residential
	rdUnnamed = 0x0000_fde8_0000012c // 65000:300: named by nothing
)

// vrfNamer names 65000:100 and 65000:200; names (collector_test.go) names
// none.
type vrfNamer struct{ names }

func (vrfNamer) VRFName(_ netip.Addr, rd uint64) string {
	return map[uint64]string{0: "global", rdMobile: "internet-mobile", rdOther: "internet-residential"}[rd]
}

func vrfRoute(rd uint64, peer string, rib types.RIBType) *types.Route {
	r := rt(edge, peer, rib, "192.0.2.0/24", 65000, 64496)
	r.PeerDistinguisher = rd
	if rib == types.LocRIB {
		r.PeerType = types.PeerTypeLocRIB
	}
	return r
}

func addChange(c *Collector, r *types.Route) {
	c.Add(with(r, types.ROVInvalid, types.ASPAUnknown, types.PostureOriginInvalid, hijack),
		with(r, types.ROVNotFound, types.ASPAUnknown, types.PostureUnverified))
}

// by_peer keeps one entry per peer instance: the same address in two VRFs,
// and two VRFs' Loc-RIBs (both at the zero address), are apart. by_vrf
// counts per VRF, unnamed RDs together.
func TestByPeerKeepsInstancesApart(t *testing.T) {
	c := NewCollector(Config{}, deltas(upd(1, 2)))
	addChange(c, vrfRoute(0, "10.0.0.1", types.AdjRIBInPre))
	addChange(c, vrfRoute(rdMobile, "10.0.0.1", types.AdjRIBInPre))
	addChange(c, vrfRoute(rdMobile, "0.0.0.0", types.LocRIB))
	addChange(c, vrfRoute(rdOther, "0.0.0.0", types.LocRIB))
	addChange(c, vrfRoute(rdUnnamed, "10.0.0.1", types.AdjRIBInPre))
	im := c.Finish(PassStats{}, edgeTime, vrfNamer{}, nil)[0].Impact

	if len(im.ByPeer) != 5 {
		t.Fatalf("by_peer has %d entries, want 5 (one per instance): %+v", len(im.ByPeer), im.ByPeer)
	}
	seen := map[string]bool{}
	for _, p := range im.ByPeer {
		seen[p.VRF+"|"+p.PeerDistinguisher+"|"+p.Peer+"|"+p.PeerType] = true
	}
	for _, want := range []string{"global||10.0.0.1|global", "internet-mobile|65000:100|10.0.0.1|global",
		"internet-mobile|65000:100|0.0.0.0|loc-rib", "internet-residential|65000:200|0.0.0.0|loc-rib", "|65000:300|10.0.0.1|global"} {
		if !seen[want] {
			t.Errorf("by_peer lacks %s: %v", want, seen)
		}
	}
	want := map[string]int{"internet-mobile": 2, "global": 1, "internet-residential": 1, "unnamed": 1}
	if len(im.ByVRF) != len(want) || im.ByVRF[0] != (VRFImpact{"internet-mobile", 2}) {
		t.Errorf("by_vrf %+v, want internet-mobile first, then %v", im.ByVRF, want)
	}
	for _, v := range im.ByVRF {
		if want[v.VRF] != v.Routes {
			t.Errorf("by_vrf %s = %d, want %d", v.VRF, v.Routes, want[v.VRF])
		}
	}
}

// ForVRFs lists a VRF's peers even when none is in the overall top, and
// says when that VRF's own list was cut.
func TestForVRFs(t *testing.T) {
	c := NewCollector(Config{Top: 1}, deltas(upd(1, 2)))
	for _, p := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"} {
		r := vrfRoute(0, "10.0.0.9", types.AdjRIBInPre)
		r.Prefix = netip.MustParsePrefix(p)
		addChange(c, r)
	}
	addChange(c, vrfRoute(rdMobile, "10.0.0.2", types.AdjRIBInPre))
	addChange(c, vrfRoute(rdMobile, "10.0.0.3", types.AdjRIBInPre))
	im := c.Finish(PassStats{}, edgeTime, vrfNamer{}, nil)[0].Impact
	if len(im.ByPeer) != 1 || im.ByPeer[0].VRF != "global" || im.ByPeer[0].Peer != "10.0.0.9" {
		t.Fatalf("overall by_peer %+v, want the busiest global peer", im.ByPeer)
	}
	mob := im.ForVRFs([]string{"internet-mobile"})
	if len(mob.ByPeer) != 1 || mob.ByPeer[0].VRF != "internet-mobile" || !mob.ListsTruncated {
		t.Errorf("ForVRFs(internet-mobile) by_peer %+v truncated %v, want one VRF peer and truncated (2 peers, top 1)",
			mob.ByPeer, mob.ListsTruncated)
	}
	if none := im.ForVRFs([]string{"unnamed"}); none.ByPeer == nil || len(none.ByPeer) != 0 {
		t.Errorf("ForVRFs(unnamed) by_peer %+v, want an empty list", none.ByPeer)
	}
	if same := im.ForVRFs(nil); len(same.ByPeer) != 1 || same.ByPeer[0].Peer != "10.0.0.9" {
		t.Errorf("ForVRFs(nil) changed by_peer: %+v", same.ByPeer)
	}
	// The record's own by_peer is untouched.
	if im.ByPeer[0].VRF != "global" {
		t.Error("ForVRFs modified the record")
	}
}
