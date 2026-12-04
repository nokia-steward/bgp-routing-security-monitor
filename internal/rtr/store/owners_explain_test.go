package store

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Gap 7 / R2: FindCoveringOwners gives the owner masks of the published
// index, index for index with its VRPs: exact while a sync is still
// building the next set, then the new owners once it is published.
func TestFindCoveringOwners(t *testing.T) {
	s := NewVRPStore()
	a, _ := s.NewOwner()
	b, _ := s.NewOwner()
	short := types.VRP{Prefix: netip.MustParsePrefix("10.0.0.0/8"), ASN: 64500, MaxLength: 24}
	long := types.VRP{Prefix: netip.MustParsePrefix("10.1.0.0/16"), ASN: 64501, MaxLength: 24}
	s.AddVRPFrom(a, short)
	s.AddVRPFrom(b, short)
	s.AddVRPFrom(a, long)
	s.RebuildIndex()
	bitA, bitB := uint64(1)<<a, uint64(1)<<b

	p := netip.MustParsePrefix("10.1.2.0/24")
	vrps, owners := s.FindCoveringOwners(p)
	if !slices.Equal(vrps, []types.VRP{short, long}) || !slices.Equal(owners, []uint64{bitA | bitB, bitA}) {
		t.Fatalf("covering %v owners %b, want [short long] [%b %b]", vrps, owners, bitA|bitB, bitA)
	}
	if !slices.Equal(vrps, s.FindCovering(p)) {
		t.Errorf("VRPs differ from FindCovering")
	}

	// b announces long and a withdraws short, mid-sync: not published.
	s.AddVRPFrom(b, long)
	s.RemoveVRPFrom(a, short)
	if _, owners = s.FindCoveringOwners(p); !slices.Equal(owners, []uint64{bitA | bitB, bitA}) {
		t.Errorf("mid-sync owners %b, want the published %b", owners, []uint64{bitA | bitB, bitA})
	}
	s.RebuildIndex()
	if _, owners = s.FindCoveringOwners(p); !slices.Equal(owners, []uint64{bitB, bitA | bitB}) {
		t.Errorf("published owners %b, want [%b %b]", owners, bitB, bitA|bitB)
	}

	// ReplaceAll (snapshot restore) data is Unowned.
	s.ReplaceAll([]types.VRP{short}, 0, 0)
	if _, owners = s.FindCoveringOwners(p); !slices.Equal(owners, []uint64{1 << Unowned}) {
		t.Errorf("restored owners %b, want Unowned", owners)
	}
	if v, o := s.FindCoveringOwners(netip.MustParsePrefix("192.0.2.0/24")); v != nil || o != nil {
		t.Errorf("uncovered: %v %v", v, o)
	}
}

// Gap 6: OwnerProviders gives each owner's own set, as copies.
func TestOwnerProviders(t *testing.T) {
	s := NewASPAStore()
	s.Announce(1, 64500, []uint32{64501})
	s.Announce(2, 64500, []uint32{64502, 64503})
	got := s.OwnerProviders(64500)
	if len(got) != 2 || !slices.Equal(got[1], []uint32{64501}) || !slices.Equal(got[2], []uint32{64502, 64503}) {
		t.Fatalf("OwnerProviders = %v", got)
	}
	got[1][0] = 0
	if again := s.OwnerProviders(64500); again[1][0] != 64501 || !s.HasProvider(64500, 64501) {
		t.Errorf("changing the result changed the store: %v", again)
	}
	if s.OwnerProviders(64999) != nil {
		t.Error("a customer without a record has owners")
	}
}
