package server

import (
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/api"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/bmp/bmptest"
)

// The peers API shows the BGP Roles of each eBGP session as both OPENs
// announced them, and none for an iBGP session or a Loc-RIB instance, where
// RFC 9234 defines no role, even when their OPENs carry one.
func TestE2EPeerRoles(t *testing.T) {
	h := startE2E(t, e2eConfig{})
	h.ready()
	provider, customer, rsClient := []byte{0}, []byte{3}, []byte{2}
	peers := map[string]struct {
		peer          bmptest.Peer
		local, remote string
	}{
		"ebgp both": {bmptest.Peer{Addr: netip.MustParseAddr("198.18.0.2"), ASN: 64502, BGPID: netip.MustParseAddr("198.18.0.2"),
			LocalRole: customer, RemoteRole: provider}, "customer", "provider"},
		"ebgp ours only": {bmptest.Peer{Addr: netip.MustParseAddr("198.18.0.3"), ASN: 64503, BGPID: netip.MustParseAddr("198.18.0.3"),
			LocalRole: provider}, "provider", ""},
		"ebgp invalid": {bmptest.Peer{Addr: netip.MustParseAddr("198.18.0.4"), ASN: 64504, BGPID: netip.MustParseAddr("198.18.0.4"),
			LocalRole: rsClient, RemoteRole: []byte{1, 1}}, "rs-client", "invalid"},
		"ibgp": {bmptest.Peer{Addr: netip.MustParseAddr("198.18.0.5"), ASN: h.feed.LocalASN, BGPID: netip.MustParseAddr("198.18.0.5"),
			LocalRole: customer, RemoteRole: provider}, "", ""},
		"loc-rib": {bmptest.Peer{Addr: netip.IPv4Unspecified(), ASN: h.feed.LocalASN, BGPID: h.feed.LocalID, Type: 3,
			LocalRole: customer, RemoteRole: provider}, "", ""},
	}
	for _, p := range peers {
		h.feed.PeerUp(p.peer)
	}
	var got map[string]api.PeerResponse
	waitUntil(t, "every Peer Up", func() bool {
		got = map[string]api.PeerResponse{}
		for _, p := range h.status().BMP {
			got[p.Addr] = p
		}
		return len(got) == len(peers)+1 // and the harness's own peer
	})
	for name, p := range peers {
		r := got[p.peer.Addr.String()]
		if r.LocalRole != p.local || r.RemoteRole != p.remote {
			t.Errorf("%s: local_role %q remote_role %q, want %q and %q", name, r.LocalRole, r.RemoteRole, p.local, p.remote)
		}
	}
}
