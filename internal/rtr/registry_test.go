package rtr

import (
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/rtrtest"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
)

// Gaps 8 and 9, R3: the registry names each cache by CacheID (its address
// today) with its owner, serial, version and when its serial last changed.
// That time moves on a new serial only, not on a poll that brings none.
func TestRegistryAndLastSerialChange(t *testing.T) {
	cfg := v2Cache()
	cfg.Refresh = 0 // poll every clamped second (20ms here)
	h := newHarness(t, cfg, 2, false)
	h.unit = 20 * time.Millisecond
	var reg Registry
	reg.Add(h.Client)
	if got := reg.Caches(); len(got) != 1 || !got[0].LastSerialChange.IsZero() || h.LastSerialChange() != (time.Time{}) {
		t.Fatalf("before any sync: %+v", got)
	}
	h.srv.SetData(rtrtest.GenVRPs(0, 3, 65001), nil)
	start := time.Now()
	h.start(t)
	h.synced(t)

	first := h.LastSerialChange()
	got := reg.Caches()
	if len(got) != 1 || got[0].ID != h.srv.Addr() || h.CacheID() != h.srv.Addr() || got[0].Owner != h.Owner() ||
		got[0].Owner == store.Unowned || got[0].ProtocolVersion != 2 || got[0].Serial != h.Serial() ||
		!got[0].LastSerialChange.Equal(first) || first.Before(start) || first.Location() != time.UTC {
		t.Fatalf("after the first sync: %+v (first change %v)", got, first)
	}

	// Polls with no new serial: the time stays.
	h.synced(t)
	h.synced(t)
	if again := h.LastSerialChange(); !again.Equal(first) {
		t.Errorf("polls without a new serial moved it: %v, was %v", again, first)
	}

	// A new serial moves it.
	h.srv.Advance(rtrtest.Delta{AnnounceVRPs: rtrtest.GenVRPs(100, 1, 65002)})
	deadline := time.Now().Add(5 * time.Second)
	for !h.LastSerialChange().After(first) {
		if time.Now().After(deadline) {
			t.Fatalf("a new serial did not move it: still %v", first)
		}
		h.synced(t)
	}
}
