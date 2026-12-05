package impact

import (
	"sync"
	"time"
)

// DefaultHistory is how many records raven serve keeps (rtr.impact.history):
// more than two days of one cache refreshing every 10 minutes. A record with
// every list at its cap measured 56.5 KiB, so 256 hold at most about 14 MiB.
const DefaultHistory = 256

// History is a ring of the last records, oldest dropped first. Records are
// immutable once pushed: readers get them by value and share their slices.
// Safe for concurrent use.
type History struct {
	mu   sync.RWMutex
	buf  []Record
	next int // where the next record goes
	n    int // records held
	seq  uint64
}

// NewHistory returns a history holding at most capacity records (at least
// 1).
func NewHistory(capacity int) *History {
	return &History{buf: make([]Record, max(capacity, 1))}
}

// Push adds records, oldest first, giving each the next seq, and returns
// them as stored.
func (h *History) Push(recs ...Record) []Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Record, 0, len(recs))
	for _, r := range recs {
		h.seq++
		r.Seq = h.seq
		h.put(r)
		out = append(out, r)
	}
	return out
}

func (h *History) put(r Record) {
	h.buf[h.next] = r
	h.next = (h.next + 1) % len(h.buf)
	h.n = min(h.n+1, len(h.buf))
}

// Filter selects records. Zero fields select everything.
type Filter struct {
	CacheID string
	// Session and Serial, if not nil, must equal the record's session_id
	// and serial_to.
	Session *uint16
	Serial  *uint32
	// Since keeps records whose End of Data is at or after it.
	Since time.Time
	// MinRoutes keeps records that changed at least that many routes.
	MinRoutes int
	// Limit caps how many records are returned, newest first; 0 is no cap.
	Limit int
}

func (f Filter) match(r *Record) bool {
	switch {
	case f.CacheID != "" && r.CacheID != f.CacheID:
	case f.Session != nil && r.SessionID != *f.Session:
	case f.Serial != nil && r.SerialTo != *f.Serial:
	case !f.Since.IsZero() && r.EndOfDataAt.Before(f.Since):
	case r.Impact.RoutesChanged < f.MinRoutes:
	default:
		return true
	}
	return false
}

// List returns the records f selects, newest first.
func (h *History) List(f Filter) []Record {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := []Record{}
	for i := 1; i <= h.n; i++ {
		r := &h.buf[(h.next-i+len(h.buf))%len(h.buf)]
		if !f.match(r) {
			continue
		}
		out = append(out, *r)
		if f.Limit > 0 && len(out) == f.Limit {
			break
		}
	}
	return out
}

// Status says how many records the history keeps and holds, and when the
// oldest one's update came.
func (h *History) Status() HistoryStatus {
	h.mu.RLock()
	defer h.mu.RUnlock()
	st := HistoryStatus{Capacity: len(h.buf), Held: h.n}
	if h.n > 0 {
		t := h.buf[(h.next-h.n+len(h.buf))%len(h.buf)].EndOfDataAt
		st.OldestAt = &t
	}
	return st
}

// Snapshot returns every record held, oldest first, for a snapshot writer
// to persist (none does yet).
func (h *History) Snapshot() []Record {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]Record, 0, h.n)
	for i := h.n; i >= 1; i-- {
		out = append(out, h.buf[(h.next-i+len(h.buf))%len(h.buf)])
	}
	return out
}

// Restore replaces the history with recs, oldest first, as Snapshot
// returned them: the newest that fit are kept, with their seqs, and new
// records continue after the highest seq.
func (h *History) Restore(recs []Record) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.buf = make([]Record, len(h.buf))
	h.next, h.n, h.seq = 0, 0, 0
	if len(recs) > len(h.buf) {
		recs = recs[len(recs)-len(h.buf):]
	}
	for _, r := range recs {
		h.put(r)
		h.seq = max(h.seq, r.Seq)
	}
}
