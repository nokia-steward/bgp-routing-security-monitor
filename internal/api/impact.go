package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/impact"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
)

// ImpactSource is what /api/v1/rtr/impact reads: the RTR update impact
// records raven serve keeps (impact.History).
type ImpactSource interface {
	List(f impact.Filter) []impact.Record
	Status() impact.HistoryStatus
}

// SetImpactHistory enables /api/v1/rtr/impact.
func (s *Server) SetImpactHistory(h ImpactSource) { s.impact = h }

// handleImpact answers GET /api/v1/rtr/impact: the RTR update impact records
// raven serve keeps, newest first (package impact). Query parameters, all
// optional: cache (a cache_id), session and serial (the update's session_id
// and serial_to), since (a duration back from now, such as 1h, or an
// RFC 3339 time), min_routes (routes changed, at least), limit, and vrf
// (VRF names: each record's by_peer lists only those VRFs' peers).
func (s *Server) handleImpact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.impact == nil {
		http.Error(w, "RTR update impact needs raven serve", http.StatusNotImplemented)
		return
	}
	f, err := parseImpactFilter(r.URL.Query(), time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// vrf (comma-separated or repeated: configured names, global, unnamed)
	// limits each record's by_peer to those VRFs' peers.
	vrfs := listParam(r.URL.Query(), "vrf")
	if err := checkVRFs(scope.Scope{VRFs: vrfs}, s.vrfs); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updates := s.impact.List(f)
	for i := range updates {
		updates[i].Impact = updates[i].Impact.ForVRFs(vrfs)
	}
	writeJSON(w, impact.Response{SchemaVersion: impact.SchemaVersion, History: s.impact.Status(), Updates: updates})
}

// parseImpactFilter reads /api/v1/rtr/impact's query parameters.
func parseImpactFilter(q url.Values, now time.Time) (impact.Filter, error) {
	f := impact.Filter{CacheID: q.Get("cache")}
	if v := q.Get("session"); v != "" {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return f, fmt.Errorf("invalid session %q: want an RTR session ID, 0-65535", v)
		}
		sess := uint16(n)
		f.Session = &sess
	}
	if v := q.Get("serial"); v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return f, fmt.Errorf("invalid serial %q: want an RTR serial, 0-4294967295", v)
		}
		serial := uint32(n)
		f.Serial = &serial
	}
	if v := q.Get("since"); v != "" {
		since, err := ParseSince(v, now)
		if err != nil {
			return f, err
		}
		f.Since = since
	}
	for name, dst := range map[string]*int{"min_routes": &f.MinRoutes, "limit": &f.Limit} {
		if v := q.Get(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return f, fmt.Errorf("invalid %s %q: want a whole number, 0 or more", name, v)
			}
			*dst = n
		}
	}
	return f, nil
}

// ParseSince reads a since value: a duration back from now (1h, 30m) or an
// RFC 3339 time. The CLI's --since takes the same.
func ParseSince(v string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(v); err == nil {
		if d < 0 {
			return time.Time{}, fmt.Errorf("invalid since %q: a duration back from now must not be negative", v)
		}
		return now.Add(-d), nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid since %q: want a duration (1h, 30m) or an RFC 3339 time", v)
	}
	return t, nil
}
