package store

import (
	"slices"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Changes is what one sync changed in one cache's own records, as RTR update
// impact reports it (package impact): the net change at that cache, which a
// masked change (below) leaves the union of caches without. Counts are exact;
// the item lists hold at most a cap of each (a list shorter than its count
// was cut), sorted: the first ones for an incremental sync, and those the
// store came to first for a full one.
//
// A change is masked when the union every lookup sees did not change with
// it: a VRP this cache withdrew that another owner still holds, one it
// announced that another owner already held, or an ASPA record whose change
// another owner's providers cover. No route can move because of it, which is
// a cross-cache divergence worth reporting rather than an impact.
type Changes struct {
	VRPAdded, VRPRemoved           int
	VRPAddedItems, VRPRemovedItems []types.VRP

	ASPAAdded, ASPAChanged, ASPARemoved int
	ASPAItems                           []ASPAChange

	VRPRemovedHeld, VRPAddedHeld, ASPAMasked int
	MaskedItems                              []MaskedChange
}

// ASPAChange is one customer AS whose record at this cache changed: the
// providers it gained and lost (an added record gains all, a removed one
// loses all), and how many it had before and has after. Provider sets can be
// hundreds long (AS14789 has about 280), so only the difference is kept.
type ASPAChange struct {
	CustomerASN          uint32
	Change               string // ASPAAdded, ASPAChanged or ASPARemoved
	ProvidersAdded       []uint32
	ProvidersRemoved     []uint32
	ProvidersBeforeCount int
	ProvidersAfterCount  int
}

// ASPA change kinds.
const (
	ASPAChangeAdded   = "added"
	ASPAChangeChanged = "changed"
	ASPAChangeRemoved = "removed"
)

// Masked change kinds.
const (
	MaskedVRPWithdrawn = "vrp_withdrawn"
	MaskedVRPAnnounced = "vrp_announced"
	MaskedASPA         = "aspa"
)

// MaskedChange is one masked change: its kind, the VRP or the ASPA customer,
// and the other owners holding it (bit o set: owner o; Unowned is data
// restored from a snapshot).
type MaskedChange struct {
	Kind        string
	VRP         types.VRP // MaskedVRPWithdrawn, MaskedVRPAnnounced
	CustomerASN uint32    // MaskedASPA
	Holders     uint64
}

// Empty reports whether nothing changed at the cache.
func (c *Changes) Empty() bool {
	return c.VRPAdded+c.VRPRemoved+c.ASPAAdded+c.ASPAChanged+c.ASPARemoved == 0
}

func (c *Changes) addMasked(max int, m MaskedChange) {
	if len(c.MaskedItems) < max {
		c.MaskedItems = append(c.MaskedItems, m)
	}
}

// NewASPAChange describes the change of a customer's record from before to
// after (sorted provider sets, nil for no record); ok is false if they are
// the same.
func NewASPAChange(customerASN uint32, before, after []uint32) (ch ASPAChange, ok bool) {
	if slices.Equal(before, after) {
		return ASPAChange{}, false
	}
	ch = ASPAChange{CustomerASN: customerASN, ProvidersBeforeCount: len(before), ProvidersAfterCount: len(after)}
	switch {
	case len(before) == 0:
		ch.Change = ASPAChangeAdded
	case len(after) == 0:
		ch.Change = ASPAChangeRemoved
	default:
		ch.Change = ASPAChangeChanged
	}
	ch.ProvidersAdded = sortedMinus(after, before)
	ch.ProvidersRemoved = sortedMinus(before, after)
	return ch, true
}

// sortedMinus returns the members of a, sorted, that are not in b, sorted.
func sortedMinus(a, b []uint32) []uint32 {
	out := []uint32{}
	j := 0
	for _, x := range a {
		for j < len(b) && b[j] < x {
			j++
		}
		if j < len(b) && b[j] == x {
			continue
		}
		out = append(out, x)
	}
	return out
}

// AddASPA counts ch and lists it if there is room.
func (c *Changes) AddASPA(max int, ch ASPAChange) {
	switch ch.Change {
	case ASPAChangeAdded:
		c.ASPAAdded++
	case ASPAChangeRemoved:
		c.ASPARemoved++
	default:
		c.ASPAChanged++
	}
	if len(c.ASPAItems) < max {
		c.ASPAItems = append(c.ASPAItems, ch)
	}
}

// AddMaskedASPA records that the change of customerASN's record at this
// cache left the union as it was; holders are the other owners with a
// record for it.
func (c *Changes) AddMaskedASPA(max int, customerASN uint32, holders uint64) {
	c.ASPAMasked++
	c.addMasked(max, MaskedChange{Kind: MaskedASPA, CustomerASN: customerASN, Holders: holders})
}

// VRPHolders returns the owners holding vrp now (bit o set: owner o), 0 if
// none, as the store holds it: changes since the last RebuildIndex
// included.
func (s *VRPStore) VRPHolders(vrp types.VRP) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.vrps[vrp].owners
}

// IncrementalVRPChanges fills c's VRP part from an incremental sync's net
// change at owner o (net: +1 a VRP o came to hold, -1 one it stopped
// holding), with the store as it is after the sync: a withdrawn VRP another
// owner still holds, or an announced one another already held, is masked.
func (s *VRPStore) IncrementalVRPChanges(o Owner, net map[types.VRP]int8, max int, c *Changes) {
	var added, removed []types.VRP
	for v, n := range net {
		if n > 0 {
			added = append(added, v)
		} else {
			removed = append(removed, v)
		}
	}
	types.SortVRPs(added)
	types.SortVRPs(removed)
	bit := uint64(1) << o
	s.mu.RLock()
	defer s.mu.RUnlock()
	c.VRPAdded, c.VRPRemoved = len(added), len(removed)
	for _, v := range removed {
		if rest := s.vrps[v].owners &^ bit; rest != 0 {
			c.VRPRemovedHeld++
			c.addMasked(max, MaskedChange{Kind: MaskedVRPWithdrawn, VRP: v, Holders: rest})
		}
	}
	for _, v := range added {
		if rest := s.vrps[v].owners &^ bit; rest != 0 {
			c.VRPAddedHeld++
			c.addMasked(max, MaskedChange{Kind: MaskedVRPAnnounced, VRP: v, Holders: rest})
		}
	}
	c.VRPAddedItems = capList(added, max)
	c.VRPRemovedItems = capList(removed, max)
}

func capList[T any](l []T, max int) []T {
	if len(l) > max {
		return slices.Clone(l[:max])
	}
	return l
}

// ReplaceOwnerChanges is ReplaceOwner reporting the full sync's change at o
// in c: the counts ReplaceOwner returns, the first max VRPs added and
// removed, and the masked ones. It works it out in the walk ReplaceOwner
// already does, so it costs one stage lookup per VRP o held, and none when
// the sync removed nothing.
func (s *VRPStore) ReplaceOwnerChanges(o Owner, stage *VRPStage, max int, c *Changes) {
	c.VRPAdded, c.VRPRemoved = s.replaceOwner(o, stage, max, c)
	types.SortVRPs(c.VRPAddedItems)
	types.SortVRPs(c.VRPRemovedItems)
}

// ASPAOwnerRecord returns o's own provider set for customerASN, sorted, as a
// copy; nil if o has no record for it.
func (s *ASPAStore) ASPAOwnerRecord(o Owner, customerASN uint32) []uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.owners[customerASN][o])
}

// ASPAUnion returns the union record's providers for customerASN, sorted;
// nil if no owner has a record for it.
func (s *ASPAStore) ASPAUnion(customerASN uint32) []uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return unionLocked(s.records[customerASN])
}

func unionLocked(r *ASPARecord) []uint32 {
	if r == nil {
		return nil
	}
	out := make([]uint32, 0, len(r.Providers))
	for p := range r.Providers {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// ASPAHolders returns the owners with a record for customerASN, less o.
func (s *ASPAStore) ASPAHolders(customerASN uint32, o Owner) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.holdersLocked(customerASN, o)
}

func (s *ASPAStore) holdersLocked(customerASN uint32, o Owner) uint64 {
	var m uint64
	for h := range s.owners[customerASN] {
		if h != o {
			m |= uint64(1) << h
		}
	}
	return m
}

// ReplaceOwnerChanges is ReplaceOwner reporting the full sync's change at o
// in c: each customer whose record at o the stage adds, changes or removes,
// and whether the union stayed the same (masked).
func (s *ASPAStore) ReplaceOwnerChanges(o Owner, stage *ASPAStage, max int, c *Changes) {
	s.mu.Lock()
	defer s.mu.Unlock()
	type was struct{ own, union []uint32 }
	before := map[uint32]was{}
	for cust, byOwner := range s.owners {
		if own, ok := byOwner[o]; ok {
			if !slices.Equal(own, stage.records[cust]) {
				before[cust] = was{slices.Clone(own), unionLocked(s.records[cust])}
			}
		}
	}
	for cust, ps := range stage.records {
		if _, ok := before[cust]; ok {
			continue
		}
		if own := s.owners[cust][o]; !slices.Equal(own, ps) {
			before[cust] = was{slices.Clone(own), unionLocked(s.records[cust])}
		}
	}
	s.replaceOwnerLocked(o, stage)

	custs := make([]uint32, 0, len(before))
	for cust := range before {
		custs = append(custs, cust)
	}
	slices.Sort(custs)
	for _, cust := range custs {
		b := before[cust]
		ch, ok := NewASPAChange(cust, b.own, s.owners[cust][o])
		if !ok {
			continue
		}
		c.AddASPA(max, ch)
		if slices.Equal(b.union, unionLocked(s.records[cust])) {
			c.AddMaskedASPA(max, cust, s.holdersLocked(cust, o))
		}
	}
}
