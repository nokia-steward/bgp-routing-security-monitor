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
			LastSerialChange: c.LastSerialChange(),
			ProtocolVersion:  c.ProtocolVersion(),
		})
	}
	return out
}
