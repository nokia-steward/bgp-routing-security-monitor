package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Route state changes, watch delivery, the RTR bulk guard and RTR session
// ends in raven serve.

// Sources of a route state change: a BMP announcement or an RTR update
// (revalidation against new VRP or ASPA data).
const (
	SourceBMP = "bmp"
	SourceRTR = "rtr"
)

var (
	// Posture transitions of routes already in the table, as published to
	// watch and the event engine. A new route is not a transition. Labels:
	// source (bmp, rtr), from and to (Postures but pending: a route not
	// validated yet has no posture to change from or to).
	RoutePostureChangesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_route_posture_changes_total",
		Help: "Total security posture transitions of routes in the table, by source (bmp, rtr) and posture before and after.",
	}, []string{"source", "from", "to"})

	// Watch events not delivered because the watcher's buffer was full.
	// No per-watcher label: watchers come and go.
	WatchEventsDroppedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "raven_watch_events_dropped_total",
		Help: "Total raven watch events dropped because a watcher was not reading fast enough.",
	})

	// Open /api/v1/watch streams: up on subscribe, down when the stream
	// ends for any reason, a stalled watcher's disconnect included.
	WatchSubscribers = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "raven_watch_subscribers",
		Help: "Number of open raven watch streams.",
	})

	// RTR updates whose posture changes exceeded events.rtr-bulk-threshold:
	// one rtr_bulk_change event each, in place of per-route events.
	EventsRTRBulkChangesTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "raven_events_rtr_bulk_changes_total",
		Help: "Total RTR updates that changed more routes than events.rtr-bulk-threshold and were reported as one rtr_bulk_change event.",
	})

	// Per-route actions the bulk guard did not run: for each suppressed
	// route event, the actions of every rule whose trigger it matched.
	EventsRTRBulkSuppressedActionsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "raven_events_rtr_bulk_suppressed_actions_total",
		Help: "Total per-route event actions (webhook, FlowSpec, log) suppressed by the RTR bulk guard.",
	})

	// Events the event engine dropped, by reason. queue_full: the engine's
	// queue was full. Only events that match a rule with an action are
	// queued (events.Engine.Emit), so every one counted here is an action,
	// a webhook or FlowSpec rule, that did not run.
	EventsDroppedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_events_dropped_total",
		Help: "Total events that matched a rule with an action but were dropped before the rule ran, by reason.",
	}, []string{"reason"})

	// RTR sessions that ended, in raven serve. Labels: cache, reason (the
	// rtr monitor NDJSON disconnect_reason set: eof, reset, error_report,
	// timeout, shutdown, version_upgrade, error).
	RTRDisconnectsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "raven_rtr_disconnects_total",
		Help: "Total RTR sessions that ended, by cache and reason.",
	}, []string{"cache", "reason"})
)

// EventsDroppedQueueFull is raven_events_dropped_total's reason for an
// event dropped because the event engine's queue was full.
const EventsDroppedQueueFull = "queue_full"

func init() {
	EventsDroppedTotal.WithLabelValues(EventsDroppedQueueFull)
	for _, source := range []string{SourceBMP, SourceRTR} {
		for _, from := range Postures {
			for _, to := range Postures {
				if from != to && from != string(types.PosturePending) && to != string(types.PosturePending) {
					RoutePostureChangesTotal.WithLabelValues(source, from, to)
				}
			}
		}
	}
}
