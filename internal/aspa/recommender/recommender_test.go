package recommender

import (
	"context"
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Relationships come from paths as neighbors sent them (Adj-RIB-In
// pre-policy). The same prefix in the router's Loc-RIB, with the router's
// own AS first as FRR 10.2 sends it, must not suggest that AS as a
// provider, nor count the pre-policy path's hops a second time.
func TestRecommendIgnoresLocRIB(t *testing.T) {
	const localAS, neighborAS, originAS = 65000, 64501, 13335
	router := netip.MustParseAddr("192.0.2.1")
	p := netip.MustParsePrefix("1.1.1.0/24")
	table := routetable.New()
	table.Insert(&types.Route{Router: router, PeerAddr: netip.MustParseAddr("192.0.2.9"), PeerASN: neighborAS,
		Prefix: p, ASPath: []uint32{neighborAS, originAS}, RIBType: types.AdjRIBInPre})
	table.Insert(&types.Route{Router: router, PeerType: types.PeerTypeLocRIB, PeerAddr: netip.IPv4Unspecified(),
		PeerASN: localAS, LocalASN: localAS, Prefix: p, ASPath: []uint32{localAS, neighborAS, originAS},
		RIBType: types.LocRIB})

	got, err := NewRecommender(table, store.NewASPAStore()).Recommend(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].CustomerASN != originAS {
		t.Fatalf("suggestions %+v, want one, for AS%d", got, originAS)
	}
	ps := got[0].SuggestedProviders
	if len(ps) != 1 || ps[0].ProviderASN != neighborAS || ps[0].ObservedCount != 1 {
		t.Errorf("AS%d providers %+v, want AS%d observed once", originAS, ps, neighborAS)
	}
}

// The lab's edge router (FRR 10.2.5, AS65001) reports its Adj-RIB-In paths
// with its own AS first. Read as received, every route from its provider
// AS65000 made AS65001 look like AS65000's provider. Read as ASPA verifies
// them, they do not; the relationships the paths really show remain.
func TestRecommendOnFRRPathsIgnoresLeadingLocalAS(t *testing.T) {
	const edge, upstream, internet, attacker = 65001, 65000, 64496, 65099
	router := netip.MustParseAddr("172.20.20.2")
	table := routetable.New()
	for i, r := range []struct {
		peer    string
		peerASN uint32
		prefix  string
		path    []uint32
	}{
		// As RAVEN stored them from the lab on 2026-12-02.
		{"10.0.0.1", upstream, "10.10.0.0/24", []uint32{edge, upstream}},
		{"10.0.0.1", upstream, "100.64.0.0/24", []uint32{edge, upstream}},
		{"10.0.0.1", upstream, "198.51.100.0/24", []uint32{edge, upstream}},
		{"10.0.0.1", upstream, "203.0.113.0/24", []uint32{edge, upstream}},
		{"2001:db8:10:2::1", upstream, "2001:db8:2121::/48", []uint32{edge, upstream, internet}},
		{"2001:db8:10:2::1", upstream, "2001:db8:6501::/48", []uint32{edge, upstream, edge}},
		{"2001:db8:10:4::2", attacker, "2001:db8:6501::/48", []uint32{edge, attacker, edge}},
	} {
		table.Insert(&types.Route{Router: router, PeerAddr: netip.MustParseAddr(r.peer), PeerASN: r.peerASN,
			LocalASN: edge, Prefix: netip.MustParsePrefix(r.prefix), PathID: uint32(i),
			ASPath: r.path, ASPathRaw: []types.ASSegment{{Type: types.ASSegmentSequence, ASNs: r.path}},
			RIBType: types.AdjRIBInPre})
	}
	aspas := store.NewASPAStore()
	aspas.AddProvider(upstream, internet)
	aspas.AddProvider(edge, upstream)

	got, err := NewRecommender(table, aspas).Recommend(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	providers := map[uint32]map[uint32]int{}
	for _, s := range got {
		providers[s.CustomerASN] = map[uint32]int{}
		for _, p := range s.SuggestedProviders {
			providers[s.CustomerASN][p.ProviderASN] = p.ObservedCount
		}
	}
	if n, ok := providers[upstream][edge]; ok {
		t.Errorf("AS%d suggested as a provider of AS%d (%d routes): the router's own leading AS was read as a hop",
			edge, upstream, n)
	}
	if providers[internet][upstream] != 1 || providers[edge][upstream] != 1 || providers[edge][attacker] != 1 {
		t.Errorf("suggestions %v, want AS%d->AS%d, AS%d->AS%d and AS%d->AS%d once each",
			providers, internet, upstream, edge, upstream, edge, attacker)
	}
}
