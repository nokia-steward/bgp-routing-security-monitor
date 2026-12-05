package rtr

import (
	"sync"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
)

// CacheInfo is one RTR cache as explain reports it: its ID, its owner in the
// shared stores, and the state of its data.
type CacheInfo struct {
	// ID is Client.CacheID: the configured address today.
	ID string
	// Owner is the client's bit in the published VRP index's owner masks
	// and its key in the ASPA store.
	Owner  store.Owner
	Serial uint32
	// SessionID is the session of the last End of Data; 0 before the
	// first sync.
	SessionID uint16
	// LastSerialChange is when an End of Data last brought a new serial;
	// zero before the first sync.
	LastSerialChange time.Time
	// ProtocolVersion is the RTR version of the current or last session; 2
	// carries ASPA, 0 before any session.
	ProtocolVersion uint8
}

// Registry lists the RTR clients of raven serve, in the order they were
// added, so the API can name the caches holding a record by their owner.
// Safe for concurrent use.
type Registry struct {
	mu      sync.RWMutex
	clients []*Client
}

// Add registers c. raven serve adds each client as it builds it.
func (r *Registry) Add(c *Client) {
	r.mu.Lock()
	r.clients = append(r.clients, c)
	r.mu.Unlock()
}

// Caches returns every registered cache's current state, in the order the
// clients were added.
func (r *Registry) Caches() []CacheInfo {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]CacheInfo, 0, len(r.clients))
	for _, c := range r.clients {
		out = append(out, CacheInfo{
			ID:               c.CacheID(),
			Owner:            c.Owner(),
			Serial:           c.Serial(),
			SessionID:        c.SessionID(),
			LastSerialChange: c.LastSerialChange(),
			ProtocolVersion:  c.ProtocolVersion(),
		})
	}
	return out
}

// CacheID returns the cache_id of the client that is owner o in the shared
// stores; "" if none is.
func (r *Registry) CacheID(o store.Owner) string {
	if r == nil {
		return ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, c := range r.clients {
		if c.Owner() == o {
			return c.CacheID()
		}
	}
	return ""
}

// Cache returns the state of the cache with cache_id id, and whether there
// is one.
func (r *Registry) Cache(id string) (CacheInfo, bool) {
	for _, ci := range r.Caches() {
		if ci.ID == id {
			return ci, true
		}
	}
	return CacheInfo{}, false
}
