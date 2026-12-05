package store

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

func cv(p string, asn uint32) types.VRP {
	pf := netip.MustParsePrefix(p)
	return types.VRP{Prefix: pf, ASN: asn, MaxLength: uint8(pf.Bits())}
}

func stageOf(vs ...types.VRP) *VRPStage {
	g := NewVRPStage()
	for _, v := range vs {
		g.Announce(v)
	}
	return g
}

// A full sync's change at one owner: what it added and removed, and which of
// those another owner's data masks. Data restored from a snapshot (Unowned)
// does not mask: the full sync drops it.
func TestReplaceOwnerChanges(t *testing.T) {
	s := NewVRPStore()
	a, _ := s.NewOwner()
	b, _ := s.NewOwner()
	v1, v2, v3, v4, v5 := cv("192.0.2.0/24", 1), cv("198.51.100.0/24", 2), cv("203.0.113.0/24", 3),
		cv("2001:db8::/32", 4), cv("2001:db8:1::/48", 5)
	s.ReplaceOwner(a, stageOf(v1, v2, v3))
	s.ReplaceOwner(b, stageOf(v2, v4))
	s.AddVRP(v5) // Unowned: restored from a snapshot

	var c Changes
	s.ReplaceOwnerChanges(a, stageOf(v1, v4, v5), 10, &c)
	if c.VRPAdded != 2 || c.VRPRemoved != 2 {
		t.Fatalf("added %d, removed %d; want 2 (v4, v5) and 2 (v2, v3)", c.VRPAdded, c.VRPRemoved)
	}
	if !slices.Equal(c.VRPAddedItems, []types.VRP{v4, v5}) || !slices.Equal(c.VRPRemovedItems, []types.VRP{v2, v3}) {
		t.Errorf("items: added %v, removed %v", c.VRPAddedItems, c.VRPRemovedItems)
	}
	// v2 removed but B holds it; v4 added but B held it. v5 was only
	// Unowned: not masked.
	if c.VRPRemovedHeld != 1 || c.VRPAddedHeld != 1 || len(c.MaskedItems) != 2 {
		t.Fatalf("masked: removed %d, added %d, items %+v; want 1, 1", c.VRPRemovedHeld, c.VRPAddedHeld, c.MaskedItems)
	}
	for _, m := range c.MaskedItems {
		if m.Holders != uint64(1)<<b {
			t.Errorf("%+v: holders %b, want B only", m, m.Holders)
		}
	}
	// ReplaceOwner's own counts agree.
	added, removed := s.ReplaceOwner(a, stageOf(v1))
	if added != 0 || removed != 2 {
		t.Errorf("ReplaceOwner after: added %d removed %d, want 0 and 2", added, removed)
	}
}

// Lists stop at their cap; the counts don't. A sync that removed nothing
// lists nothing removed.
func TestReplaceOwnerChangesCapped(t *testing.T) {
	s := NewVRPStore()
	a, _ := s.NewOwner()
	var all []types.VRP
	for i := range 20 {
		all = append(all, cv(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16).String(), 1))
	}
	var c Changes
	s.ReplaceOwnerChanges(a, stageOf(all...), 3, &c)
	if c.VRPAdded != 20 || len(c.VRPAddedItems) != 3 || c.VRPRemoved != 0 || len(c.VRPRemovedItems) != 0 {
		t.Fatalf("capped full sync: %+v", c)
	}
	var d Changes
	s.ReplaceOwnerChanges(a, stageOf(), 3, &d)
	if d.VRPRemoved != 20 || len(d.VRPRemovedItems) != 3 {
		t.Fatalf("emptying resync: %+v", d)
	}
}

func TestIncrementalVRPChanges(t *testing.T) {
	s := NewVRPStore()
	a, _ := s.NewOwner()
	b, _ := s.NewOwner()
	v1, v2, v3 := cv("192.0.2.0/24", 1), cv("198.51.100.0/24", 2), cv("203.0.113.0/24", 3)
	s.AddVRPFrom(b, v1)
	s.AddVRPFrom(b, v3)
	// A withdrew v1 (B holds it) and v2 (nobody does), announced v3 (B
	// already held it).
	s.AddVRPFrom(a, v3)
	var c Changes
	s.IncrementalVRPChanges(a, map[types.VRP]int8{v1: -1, v2: -1, v3: +1}, 10, &c)
	if c.VRPAdded != 1 || c.VRPRemoved != 2 || c.VRPRemovedHeld != 1 || c.VRPAddedHeld != 1 {
		t.Fatalf("changes = %+v", c)
	}
	if !slices.Equal(c.VRPRemovedItems, []types.VRP{v1, v2}) {
		t.Errorf("removed items %v, want sorted [v1 v2]", c.VRPRemovedItems)
	}
}

func TestASPAReplaceOwnerChanges(t *testing.T) {
	s := NewASPAStore()
	a, b := Owner(1), Owner(2)
	s.Announce(a, 100, []uint32{1, 2})
	s.Announce(a, 200, []uint32{3})
	s.Announce(b, 200, []uint32{3})
	stage := NewASPAStage()
	stage.Announce(100, []uint32{1, 2, 5})
	stage.Announce(300, []uint32{7})
	var c Changes
	s.ReplaceOwnerChanges(a, stage, 10, &c)
	if c.ASPAAdded != 1 || c.ASPAChanged != 1 || c.ASPARemoved != 1 || len(c.ASPAItems) != 3 {
		t.Fatalf("ASPA changes = %+v", c)
	}
	byCust := map[uint32]ASPAChange{}
	for _, it := range c.ASPAItems {
		byCust[it.CustomerASN] = it
	}
	if x := byCust[100]; x.Change != ASPAChangeChanged || !slices.Equal(x.ProvidersAdded, []uint32{5}) || len(x.ProvidersRemoved) != 0 {
		t.Errorf("AS100: %+v", x)
	}
	// AS200 removed at A, but B's record has the same providers: masked.
	if c.ASPAMasked != 1 || len(c.MaskedItems) != 1 || c.MaskedItems[0].CustomerASN != 200 ||
		c.MaskedItems[0].Holders != uint64(1)<<b {
		t.Errorf("masked: %d %+v, want AS200 held by B", c.ASPAMasked, c.MaskedItems)
	}
	if got := s.ASPAOwnerRecord(a, 100); !slices.Equal(got, []uint32{1, 2, 5}) {
		t.Errorf("A's AS100 after: %v", got)
	}
}

func TestNewASPAChange(t *testing.T) {
	if _, ok := NewASPAChange(1, []uint32{1, 2}, []uint32{1, 2}); ok {
		t.Error("same set: a change")
	}
	ch, ok := NewASPAChange(1, []uint32{1, 3, 5}, []uint32{2, 3, 6})
	if !ok || ch.Change != ASPAChangeChanged || !slices.Equal(ch.ProvidersAdded, []uint32{2, 6}) ||
		!slices.Equal(ch.ProvidersRemoved, []uint32{1, 5}) || ch.ProvidersBeforeCount != 3 || ch.ProvidersAfterCount != 3 {
		t.Errorf("diff = %+v", ch)
	}
	if ch, _ := NewASPAChange(1, nil, []uint32{4}); ch.Change != ASPAChangeAdded {
		t.Errorf("from none: %+v", ch)
	}
	if ch, _ := NewASPAChange(1, []uint32{4}, nil); ch.Change != ASPAChangeRemoved || !slices.Equal(ch.ProvidersRemoved, []uint32{4}) {
		t.Errorf("to none: %+v", ch)
	}
}
