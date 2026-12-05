package impact

import (
	"testing"
	"time"
)

func rec(cache string, session uint16, serial uint32, routes int, at time.Time) Record {
	return Record{CacheID: cache, SessionID: session, SerialTo: serial, EndOfDataAt: at,
		Impact: Impact{RoutesChanged: routes}}
}

func TestHistory(t *testing.T) {
	h := NewHistory(3)
	t0 := time.Unix(1_800_000_000, 0)
	for i := range 5 {
		h.Push(rec("a", 7, uint32(i), i, t0.Add(time.Duration(i)*time.Minute)))
	}
	all := h.List(Filter{})
	if len(all) != 3 || all[0].SerialTo != 4 || all[2].SerialTo != 2 || all[0].Seq != 5 {
		t.Fatalf("held = %+v, want serials 4, 3, 2 newest first", all)
	}
	st := h.Status()
	if st.Capacity != 3 || st.Held != 3 || !st.OldestAt.Equal(t0.Add(2*time.Minute)) {
		t.Errorf("status = %+v", st)
	}
	serial, session := uint32(3), uint16(7)
	for name, tc := range map[string]struct {
		f    Filter
		want int
	}{
		"serial":     {Filter{Serial: &serial}, 1},
		"session":    {Filter{Session: &session}, 3},
		"cache":      {Filter{CacheID: "b"}, 0},
		"since":      {Filter{Since: t0.Add(3 * time.Minute)}, 2},
		"min_routes": {Filter{MinRoutes: 4}, 1},
		"limit":      {Filter{Limit: 2}, 2},
	} {
		if got := len(h.List(tc.f)); got != tc.want {
			t.Errorf("%s: %d records, want %d", name, got, tc.want)
		}
	}

	// Snapshot and Restore: the newest that fit, seqs kept, new ones after.
	snap := h.Snapshot()
	if len(snap) != 3 || snap[0].SerialTo != 2 {
		t.Fatalf("snapshot = %+v, want oldest first", snap)
	}
	h2 := NewHistory(2)
	h2.Restore(snap)
	if got := h2.List(Filter{}); len(got) != 2 || got[0].Seq != 5 || got[1].Seq != 4 {
		t.Fatalf("restored = %+v", got)
	}
	if r := h2.Push(rec("a", 7, 9, 0, t0)); r[0].Seq != 6 {
		t.Errorf("seq after restore = %d, want 6", r[0].Seq)
	}
}
