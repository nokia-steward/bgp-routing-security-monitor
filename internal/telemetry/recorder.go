package telemetry

import (
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Recorder is the sink for RTR SessionEvents. Each recorded event is written
// as one NDJSON line to the configured sink and mirrored onto a buffered
// channel for downstream consumers (e.g. the anomaly detector).
//
// A nil *Recorder is a valid no-op: Record and Close may be called on it
// safely. This lets callers hold an optional recorder without nil checks at
// every call site.
type Recorder struct {
	mu  sync.Mutex
	enc *json.Encoder

	events chan SessionEvent
	log    *slog.Logger
}

// NewRecorder returns a Recorder that writes NDJSON to sink and buffers up to
// buf events on the channel returned by Events. A buf of 0 uses an unbuffered
// channel; sends that would block are dropped (see Record).
func NewRecorder(sink io.Writer, buf int, log *slog.Logger) *Recorder {
	if log == nil {
		log = slog.Default()
	}
	if buf < 0 {
		buf = 0
	}
	return &Recorder{
		enc:    json.NewEncoder(sink),
		events: make(chan SessionEvent, buf),
		log:    log.With("subsystem", "telemetry"),
	}
}

// Events returns the channel on which recorded events are emitted. Consumers
// must drain it promptly; a full channel causes Record to drop events rather
// than block the producing RTR read loop.
func (r *Recorder) Events() <-chan SessionEvent {
	if r == nil {
		return nil
	}
	return r.events
}

// Record writes ev as an NDJSON line and performs a non-blocking send on the
// event channel. It is safe to call on a nil Recorder (no-op). If ev.Timestamp
// is the zero value it is stamped with the current time. Timestamps are
// written in UTC.
func (r *Recorder) Record(ev SessionEvent) {
	if r == nil {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now()
	}
	ev.Timestamp = ev.Timestamp.UTC()
	ev.SchemaVersion = NDJSONSchemaVersion

	r.mu.Lock()
	if err := r.enc.Encode(ev); err != nil {
		r.log.Error("failed to write telemetry event", "error", err, "cache", ev.Cache, "event_type", ev.EventType)
	}
	r.mu.Unlock()

	// Non-blocking send: a stalled or absent consumer must never wall the RTR
	// read loop. Dropped events are logged so the gap is visible.
	select {
	case r.events <- ev:
	default:
		r.log.Warn("telemetry event channel full, dropping event", "cache", ev.Cache, "event_type", ev.EventType)
	}
}

// anomalyRecord is the NDJSON form of a detected anomaly, written to the same
// sink as SessionEvent. event_type is always "anomaly".
type anomalyRecord struct {
	Timestamp time.Time `json:"timestamp"`
	Cache     string    `json:"cache"`
	EventType string    `json:"event_type"`
	// SchemaVersion is NDJSONSchemaVersion.
	SchemaVersion int                `json:"schema_version"`
	Category      string             `json:"category"`
	Trigger       string             `json:"trigger"`
	Severity      string             `json:"severity"`
	ZScores       map[string]float64 `json:"z_scores,omitempty"`
	Raw           map[string]float64 `json:"raw,omitempty"`
	UpdateID      string             `json:"update_id,omitempty"`
}

// RecordAnomaly writes ev as an NDJSON "anomaly" record to the same sink as
// Record, serialized by the same mutex so an anomaly line never interleaves
// with a SessionEvent line. Unlike Record it does not echo onto the event
// channel: anomalies are terminal outputs, not inputs to further detection.
// Safe to call on a nil Recorder (no-op).
func (r *Recorder) RecordAnomaly(ev *AnomalyEvent) {
	if r == nil || ev == nil {
		return
	}
	rec := anomalyRecord{
		Timestamp:     ev.Timestamp.UTC(),
		Cache:         ev.Cache,
		EventType:     "anomaly",
		SchemaVersion: NDJSONSchemaVersion,
		Category:      ev.Category,
		Trigger:       anomalyTrigger(ev),
		Severity:      ev.Severity,
		ZScores:       ev.ZScores,
		Raw:           ev.Raw,
		UpdateID:      ev.UpdateID,
	}

	r.mu.Lock()
	if err := r.enc.Encode(rec); err != nil {
		r.log.Error("failed to write anomaly event", "error", err, "cache", ev.Cache, "trigger", rec.Trigger)
	}
	r.mu.Unlock()
}

// write writes rec, a cross-cache comparison record of type eventType about
// cache, as one NDJSON line, serialized with every other record. Like
// RecordAnomaly it does not echo onto the event channel. Safe on a nil
// Recorder (no-op).
func (r *Recorder) write(rec any, cache, eventType string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if err := r.enc.Encode(rec); err != nil {
		r.log.Error("failed to write comparison record", "error", err, "cache", cache, "event_type", eventType)
	}
	r.mu.Unlock()
}

// anomalyTrigger derives the record's trigger string. On a correlated trip the
// detector sets Trigger == "correlated"; the record instead lists the metrics
// that crossed the soft threshold, joined with "+" in canonical order for
// readable logs and demos. Any other trigger (a hard-trip metric name or a
// structural event type) passes through unchanged.
func anomalyTrigger(ev *AnomalyEvent) string {
	if ev.Trigger != "correlated" {
		return ev.Trigger
	}
	var names []string
	for _, m := range trackedMetrics {
		if _, ok := ev.ZScores[m]; ok {
			names = append(names, m)
		}
	}
	if len(names) == 0 {
		return ev.Trigger
	}
	return strings.Join(names, "+")
}

// Close closes the event channel. It is safe to call on a nil Recorder and
// must be called at most once. After Close, Record must not be called.
func (r *Recorder) Close() {
	if r == nil {
		return
	}
	close(r.events)
}

// staleRecord, staleResolvedRecord and dataRegressedRecord are the NDJSON
// forms of a DataEvent (see DataTracker).
type staleRecord struct {
	Timestamp          time.Time     `json:"timestamp"`
	Cache              string        `json:"cache"`
	EventType          string        `json:"event_type"`
	SchemaVersion      int           `json:"schema_version"`
	Serial             uint32        `json:"serial"`
	LastChange         time.Time     `json:"last_change"`
	GapNS              time.Duration `json:"gap_ns"`
	ExpectedGapNS      time.Duration `json:"expected_gap_ns"`
	SyncsWithoutChange int           `json:"syncs_without_change"`
	ThresholdSource    string        `json:"threshold_source"`
	GapsLearned        int           `json:"gaps_learned"`
	Scope              string        `json:"scope,omitempty"`
	CacheState         string        `json:"cache_state"`
	UpdateID           string        `json:"update_id,omitempty"`
}

type staleResolvedRecord struct {
	Timestamp     time.Time     `json:"timestamp"`
	Cache         string        `json:"cache"`
	EventType     string        `json:"event_type"`
	SchemaVersion int           `json:"schema_version"`
	StaleSince    time.Time     `json:"stale_since"`
	DurationNS    time.Duration `json:"duration_ns"`
	LastChange    time.Time     `json:"last_change"`
	GapNS         time.Duration `json:"gap_ns"`
	SerialBefore  uint32        `json:"serial_before"`
	SerialAfter   uint32        `json:"serial_after"`
	SyncType      SyncType      `json:"sync_type"`
	Resolution    string        `json:"resolution"`
	VRPAdded      int           `json:"vrp_added"`
	VRPRemoved    int           `json:"vrp_removed"`
	ASPAAdded     int           `json:"aspa_added"`
	ASPARemoved   int           `json:"aspa_removed"`
	UpdateID      string        `json:"update_id,omitempty"`
}

type dataRegressedRecord struct {
	Timestamp       time.Time     `json:"timestamp"`
	Cache           string        `json:"cache"`
	EventType       string        `json:"event_type"`
	SchemaVersion   int           `json:"schema_version"`
	SerialBefore    uint32        `json:"serial_before"`
	SerialAfter     uint32        `json:"serial_after"`
	SyncType        SyncType      `json:"sync_type"`
	DataFingerprint string        `json:"data_fingerprint"`
	FirstCurrent    time.Time     `json:"first_current"`
	LastCurrent     time.Time     `json:"last_current"`
	AgoNS           time.Duration `json:"ago_ns"`
	UpdateID        string        `json:"update_id,omitempty"`
}

// dataRecord returns ev's NDJSON record.
func dataRecord(ev DataEvent) any {
	ts := ev.Timestamp.UTC()
	switch ev.Kind {
	case DataStale:
		return staleRecord{
			Timestamp: ts, Cache: ev.Cache, EventType: string(ev.Kind), SchemaVersion: NDJSONSchemaVersion, UpdateID: ev.UpdateID,
			Serial: ev.Serial, LastChange: ev.LastChange.UTC(), GapNS: ev.Gap, ExpectedGapNS: ev.ExpectedGap,
			SyncsWithoutChange: ev.SyncsWithoutChange, ThresholdSource: string(ev.ThresholdSource),
			GapsLearned: ev.GapsLearned, Scope: ev.Scope, CacheState: ev.CacheState,
		}
	case DataStaleResolved:
		return staleResolvedRecord{
			Timestamp: ts, Cache: ev.Cache, EventType: string(ev.Kind), SchemaVersion: NDJSONSchemaVersion, UpdateID: ev.UpdateID,
			StaleSince: ev.StaleSince.UTC(), DurationNS: ev.Duration, LastChange: ev.LastChange.UTC(), GapNS: ev.Gap,
			SerialBefore: ev.SerialBefore, SerialAfter: ev.SerialAfter, SyncType: ev.SyncType, Resolution: ev.Resolution,
			VRPAdded: ev.VRPAdded, VRPRemoved: ev.VRPRemoved, ASPAAdded: ev.ASPAAdded, ASPARemoved: ev.ASPARemoved,
		}
	default:
		return dataRegressedRecord{
			Timestamp: ts, Cache: ev.Cache, EventType: string(ev.Kind), SchemaVersion: NDJSONSchemaVersion, UpdateID: ev.UpdateID,
			SerialBefore: ev.SerialBefore, SerialAfter: ev.SerialAfter, SyncType: ev.SyncType,
			DataFingerprint: ev.Fingerprint, FirstCurrent: ev.FirstCurrent.UTC(), LastCurrent: ev.LastCurrent.UTC(), AgoNS: ev.Ago,
		}
	}
}

// RecordData writes ev as its NDJSON record (stale, stale_resolved or
// data_regressed), serialized with every other record. Like RecordAnomaly it
// does not echo onto the event channel. Safe on a nil Recorder (no-op).
func (r *Recorder) RecordData(ev DataEvent) {
	r.write(dataRecord(ev), ev.Cache, string(ev.Kind))
}
