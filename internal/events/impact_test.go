package events

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/impact"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

func impactEvent(lost, invalid, routes, masked int, full bool) Event {
	r := &impact.Record{UpdateID: "rpki-a:3323/7/2", CacheID: "rpki-a:3323", SerialTo: 2}
	r.Impact.RoutesChanged = routes
	r.Impact.Classes = impact.Classes{CoverageLost: lost, NewlyInvalid: invalid}
	r.Masked.VRPWithdrawnStillHeld = masked
	if full {
		reason := "reconnect"
		r.FullSyncReason = &reason
	}
	return Event{Type: EventTypeRTRUpdateImpact, CacheName: r.CacheID, Serial: 2, Source: SourceRTR,
		UpdateIDs: []string{r.UpdateID}, Impact: r}
}

func ip(n int) *int { return &n }

// The rtr_update_impact trigger fires when any threshold it has is reached.
// Unset: 10 routes losing coverage or 10 newly invalid, full syncs
// included; routine deltas (case 3 of the design: every count 0) never fire.
func TestImpactTrigger(t *testing.T) {
	def, err := buildTrigger(config.TriggerConfig{Type: "rtr_update_impact"})
	if err != nil {
		t.Fatal(err)
	}
	f := false
	custom, err := buildTrigger(config.TriggerConfig{Type: "rtr_update_impact", MinCoverageLost: ip(0),
		MinNewlyInvalid: ip(0), MinRoutesChanged: ip(1), MinMasked: ip(3), FullSyncs: &f})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		ev          Event
		def, custom bool
	}{
		{"routine delta", impactEvent(0, 0, 0, 0, false), false, false},
		{"9 lost", impactEvent(9, 0, 9, 0, false), false, true},
		{"10 lost", impactEvent(10, 0, 10, 0, false), true, true},
		{"10 newly invalid", impactEvent(0, 10, 10, 0, false), true, true},
		{"masked only", impactEvent(0, 0, 0, 3, false), false, true},
		{"full sync, 10 lost", impactEvent(10, 0, 10, 0, true), true, false},
		{"another event type", Event{Type: EventTypeRTRBulkChange}, false, false},
	} {
		if got := def.Matches(tc.ev); got != tc.def {
			t.Errorf("%s: default trigger %v, want %v", tc.name, got, tc.def)
		}
		if got := custom.Matches(tc.ev); got != tc.custom {
			t.Errorf("%s: custom trigger %v, want %v", tc.name, got, tc.custom)
		}
	}
	for _, bad := range []config.TriggerConfig{
		{Type: "rtr_update_impact", MinCoverageLost: ip(-1)},
		{Type: "rtr_update_impact", MinCoverageLost: ip(0), MinNewlyInvalid: ip(0)},
	} {
		if _, err := buildTrigger(bad); err == nil {
			t.Errorf("trigger %+v accepted", bad)
		}
	}
}

// rtr_update_impact reaches notification actions only.
func TestImpactEventReachesNotificationActionsOnly(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	notify := &notifyAction{countAction{wg: &wg}}
	mitigate := &countAction{}
	rule := &Rule{Name: "any", Trigger: &alwaysTrigger{}, Actions: []Action{notify, mitigate}, log: slog.New(slog.DiscardHandler)}
	rule.Evaluate(context.Background(), impactEvent(10, 0, 10, 0, false))
	wg.Wait()
	if notify.count() != 1 || mitigate.count() != 0 {
		t.Errorf("notification action ran %d times, other action %d; want 1 and 0", notify.count(), mitigate.count())
	}
}

// The webhook body carries update_ids and the record without its item
// lists, top lists cut to five.
func TestWebhookPayloadCarriesImpact(t *testing.T) {
	ev := impactEvent(12, 0, 12, 0, false)
	for i := range 8 {
		ev.Impact.Impact.TopPrefixes = append(ev.Impact.Impact.TopPrefixes, impact.PrefixImpact{Prefix: "192.0.2.0/24", Routes: 8 - i})
	}
	ev.Impact.Records.VRP.WithdrawnItems = []impact.VRP{{Prefix: "192.0.2.0/24", ASN: 65000, MaxLength: 24}}
	p := (&WebhookAction{ruleName: "r"}).buildPayload(ev)
	b, _ := json.Marshal(p)
	body := string(b)
	if p.Impact == nil || len(p.Impact.Impact.TopPrefixes) != 5 || !p.Impact.Impact.ListsTruncated ||
		p.Impact.Impact.Classes.CoverageLost != 12 || len(p.UpdateIDs) != 1 {
		t.Fatalf("payload = %s", body)
	}
	if strings.Contains(body, "withdrawn_items") || !strings.Contains(body, `"update_ids":["rpki-a:3323/7/2"]`) {
		t.Errorf("payload has item lists, or no update_ids: %s", body)
	}
	// The record the event carries is not modified.
	if len(ev.Impact.Impact.TopPrefixes) != 8 {
		t.Error("buildPayload cut the event's own record")
	}
}

// An rtr_bulk_change event carries the update_ids of its pass.
func TestRTRBulkChangeCarriesUpdateIDs(t *testing.T) {
	e := batchEngine(1, batchRule("bulk", &RTRBulkChangeTrigger{}, 1))
	b := e.NewRTRBatch([]string{"rtr1:323"}, 3)
	b.SetUpdateIDs([]string{"rtr1:323/7/3"})
	for i := range 3 {
		b.Add(rtrChange(i, types.PostureSecured, types.PostureOriginOnly))
	}
	emit, got := collect()
	b.Flush(emit)
	if len(*got) != 1 || (*got)[0].Type != EventTypeRTRBulkChange || len((*got)[0].UpdateIDs) != 1 ||
		(*got)[0].UpdateIDs[0] != "rtr1:323/7/3" {
		t.Fatalf("bulk events = %+v", *got)
	}
}
