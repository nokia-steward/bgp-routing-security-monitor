package aspa

import (
	"testing"
	"unsafe"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Every route keeps its hops, and the table holds millions of routes: a hop
// must stay small, and FailingHop must point into the hop list rather than
// cost an allocation per hop walked.
func TestHopMemory(t *testing.T) {
	if got := unsafe.Sizeof(types.ASPAHop{}); got != 12 {
		t.Errorf("ASPAHop is %d bytes, want 12", got)
	}
	s := store.NewASPAStore()
	s.AddProvider(64499, 64510)
	a := NewAnnotator(s)
	route := &types.Route{ASPath: []uint32{64496, 64497, 64498, 64499}}
	for proc, hops := range map[types.ASPAProcedure]int{types.ASPAUpstream: 3, types.ASPADownstream: 6} {
		got := a.ValidateProcedure(route, proc)
		if len(got.HopDetails) != hops {
			t.Errorf("%s: %d hops, want %d", proc, len(got.HopDetails), hops)
		}
		if proc == types.ASPAUpstream && got.FailingHop != &got.HopDetails[0] {
			t.Errorf("%s: FailingHop %+v is not the first hop", proc, got.FailingHop)
		}
		// The compressed path and the hop list.
		if n := testing.AllocsPerRun(100, func() { a.ValidateProcedure(route, proc) }); n > 2 {
			t.Errorf("%s: %v allocations, want at most 2", proc, n)
		}
	}
}
