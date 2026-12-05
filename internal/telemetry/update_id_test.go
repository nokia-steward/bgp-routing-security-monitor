package telemetry

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// Data events carry the update_id of the update whose data they observed: the
// cache's last sync's, whether found at a sync or between syncs (Tick), and
// so do the structural anomalies they raise and their NDJSON records.
func TestDataEventsCarryUpdateID(t *testing.T) {
	tr := NewDataTracker()
	tr.SetThreshold(time.Minute)
	at := time.Unix(1_800_000_000, 0)
	ev := syncAt("c", at, 4, "set-a")
	ev.UpdateID = "c/7/4"
	tr.Observe(ev)
	des := tr.Tick(at.Add(5 * time.Minute))
	if len(des) != 1 || des[0].Kind != DataStale || des[0].UpdateID != "c/7/4" {
		t.Fatalf("tick: %+v, want one stale event for c/7/4", des)
	}
	if a := des[0].Anomaly(); a == nil || a.UpdateID != "c/7/4" {
		t.Errorf("anomaly %+v", a)
	}
	var buf bytes.Buffer
	rec := NewRecorder(&buf, 8, slog.New(slog.DiscardHandler))
	rec.RecordData(des[0])
	rec.RecordAnomaly(des[0].Anomaly())
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil || m["update_id"] != "c/7/4" {
			t.Errorf("record %s: update_id %v, want c/7/4", line, m["update_id"])
		}
	}

	// A later sync's events carry its own update.
	next := syncAt("c", at.Add(6*time.Minute), 5, "set-b")
	next.UpdateID = "c/7/5"
	for _, de := range tr.Observe(next) {
		if de.UpdateID != "c/7/5" {
			t.Errorf("%s event at the next sync: update_id %q, want c/7/5", de.Kind, de.UpdateID)
		}
	}
}

// A statistical anomaly carries the update_id of the sync it was found in.
func TestStatisticalAnomalyCarriesUpdateID(t *testing.T) {
	d := NewDetector(DefaultAnomalyConfig())
	at, serial := warmSerial(d, testCache)
	ev := pollAt(testCache, at.Add(2400*time.Second), serial+1, "", true)
	ev.UpdateID = "x/7/151"
	a := d.ObserveSyncEvent(ev)
	if a == nil || a.UpdateID != "x/7/151" {
		t.Fatalf("anomaly %+v, want update_id x/7/151", a)
	}
}
