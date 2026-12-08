package server

import (
	"net/netip"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/events"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/impact"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/metrics"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation"
)

// RTR update impact (design/rtr-impact.md).
//
// Every RTR update that changed a cache's data reaches requestRTRUpdate with
// its own delta, whose store.Update says which update it was and what it
// changed at its cache. The revalidation pass that takes the update (one
// pass can take several) gets an impact.Collector (startRevalidation), which
// notifyRevalidated feeds with every route the pass changes, the same
// changes it publishes. When the pass ends, finishImpact makes one record
// per update: kept in impactHistory for /api/v1/rtr/impact, counted in the
// raven_rtr_update_* metrics, logged, and offered to the event engine as an
// rtr_update_impact event. There is no second revalidation path: impact
// rides on the pass the update asked for anyway.

// impactDelta returns d for RTR update impact, its cause set: the first
// update of a cache after the stores were restored from a snapshot replaces
// restored data.
func (s *Server) impactDelta(d *store.Delta) *store.Delta {
	if d == nil || d.Update == nil {
		return nil
	}
	if s.rpkiRestored && d.Update.PreviousSessionID == nil {
		d.Update.Cause = store.UpdateCauseSnapshotRestore
	}
	return d
}

// impactResolver names caches and routers for impact records.
type impactResolver struct{ s *Server }

func (r impactResolver) CacheID(o store.Owner) string { return r.s.rtrRegistry.CacheID(o) }

func (r impactResolver) VRFName(router netip.Addr, rd uint64) string {
	return r.s.vrfs.Name(router, rd)
}

func (r impactResolver) RouterName(router netip.Addr) string {
	if r.s.bmpListen == nil {
		return ""
	}
	return r.s.bmpListen.RouterName(router)
}

// cachesCompared is how many caches other than u's had synced: what u's
// masked changes were compared with.
func (s *Server) cachesCompared(u *store.Update) int {
	n := 0
	for _, ci := range s.rtrRegistry.Caches() {
		if ci.ID != u.CacheID && !ci.LastSerialChange.IsZero() {
			n++
		}
	}
	return n
}

// finishImpact ends the pass's impact collection: one record per update it
// covered. It runs on ingestLoop when the pass rv ends.
func (s *Server) finishImpact(rv *validation.Revalidation, took time.Duration) {
	c := s.impactCollector
	s.impactCollector = nil
	if c.Updates() == 0 {
		return
	}
	recs := c.Finish(impact.PassStats{Full: rv.Full, Candidates: rv.Candidates, Revalidated: rv.Checked,
		Changed: rv.Changed, Skipped: rv.Skipped, ASPAScanned: rv.ASPAScanned, Took: took},
		time.Now(), impactResolver{s}, s.cachesCompared)
	for _, r := range s.impactHistory.Push(recs...) {
		observeImpact(&r)
		im := r.Impact
		s.log.Info("RTR update impact", "update_id", r.UpdateID, "cause", r.Cause, "sync_type", deref(r.SyncType),
			"vrp_announced", r.Records.VRP.Announced, "vrp_withdrawn", r.Records.VRP.Withdrawn,
			"aspa_changed", r.Records.ASPA.Added+r.Records.ASPA.Changed+r.Records.ASPA.Removed,
			"masked", r.Masked.VRPWithdrawnStillHeld+r.Masked.VRPAnnouncedAlreadyHeld+r.Masked.ASPAMasked,
			"routes_changed", im.RoutesChanged, "coverage_lost", im.Classes.CoverageLost,
			"newly_invalid", im.Classes.NewlyInvalid, "attribution", im.Attribution)
		if s.eventEngine != nil {
			rec := r
			s.emitEvent(events.Event{ID: events.NewID(), Timestamp: time.Now(), Type: events.EventTypeRTRUpdateImpact,
				CacheName: r.CacheID, Serial: r.SerialTo, Source: events.SourceRTR,
				UpdateIDs: []string{r.UpdateID}, Impact: &rec})
		}
	}
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// updateIDs lists the update_ids of a pass's updates, in order, once each.
func updateIDs(updates []rtrUpdate) []string {
	var out []string
	seen := map[string]bool{}
	for _, u := range updates {
		if u.delta == nil || u.delta.Update == nil {
			continue
		}
		if id := u.delta.Update.ID(); !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// observeImpact counts a record in the raven_rtr_update_* metrics.
func observeImpact(r *impact.Record) {
	c := r.CacheID
	st := "none"
	if r.SyncType != nil {
		st = *r.SyncType
	}
	metrics.RTRUpdatesTotal.WithLabelValues(c, st).Inc()
	v, a := r.Records.VRP, r.Records.ASPA
	for op, n := range map[[2]string]int{{"vrp", "announced"}: v.Announced, {"vrp", "withdrawn"}: v.Withdrawn,
		{"aspa", "added"}: a.Added, {"aspa", "changed"}: a.Changed, {"aspa", "removed"}: a.Removed} {
		metrics.RTRUpdateRecordsTotal.WithLabelValues(c, op[0], op[1]).Add(float64(n))
	}
	m := r.Masked
	metrics.RTRUpdateMaskedRecordsTotal.WithLabelValues(c, "vrp_withdrawn").Add(float64(m.VRPWithdrawnStillHeld))
	metrics.RTRUpdateMaskedRecordsTotal.WithLabelValues(c, "vrp_announced").Add(float64(m.VRPAnnouncedAlreadyHeld))
	metrics.RTRUpdateMaskedRecordsTotal.WithLabelValues(c, "aspa").Add(float64(m.ASPAMasked))
	im := r.Impact
	for _, t := range im.Transitions {
		metrics.RTRUpdateRouteTransitionsTotal.WithLabelValues(c, t.Dimension, t.From, t.To).Add(float64(t.Routes))
	}
	cl := im.Classes
	metrics.RTRUpdateRouteClassesTotal.WithLabelValues(c, "coverage_lost").Add(float64(cl.CoverageLost))
	metrics.RTRUpdateRouteClassesTotal.WithLabelValues(c, "newly_invalid").Add(float64(cl.NewlyInvalid))
	metrics.RTRUpdateRouteClassesTotal.WithLabelValues(c, "coverage_gained").Add(float64(cl.CoverageGained))
	metrics.RTRUpdateRouteClassesTotal.WithLabelValues(c, "invalid_cleared").Add(float64(cl.InvalidCleared))
	metrics.RTRUpdateRoutesChanged.WithLabelValues(c).Observe(float64(im.RoutesChanged))
}
