package events

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/metrics"
)

// droppedQueueFull reads raven_events_dropped_total{reason="queue_full"}.
func droppedQueueFull(t *testing.T) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "raven_events_dropped_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "reason" && l.GetValue() == metrics.EventsDroppedQueueFull {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	t.Fatal("raven_events_dropped_total{reason=queue_full} is not exported")
	return 0
}

// countingTrigger counts the events it is asked about and matches those
// whose route is in Supernet.
type countingTrigger struct {
	PrefixTrigger
	mu    sync.Mutex
	asked int
}

func (t *countingTrigger) Matches(ev Event) bool {
	t.mu.Lock()
	t.asked++
	t.mu.Unlock()
	return t.PrefixTrigger.Matches(ev)
}

func (t *countingTrigger) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.asked
}

func newPrematchEngine() (*Engine, *countAction) {
	act := &countAction{}
	rules := []*Rule{
		{Name: "default-route", Trigger: &PrefixTrigger{Supernet: netip.MustParsePrefix("0.0.0.0/0")}},                      // no action
		{Name: "doc-net", Trigger: &PrefixTrigger{Supernet: netip.MustParsePrefix("192.0.2.0/24")}, Actions: []Action{act}}, // acts
	}
	for _, r := range rules {
		r.log = slog.New(slog.NewTextHandler(io.Discard, nil))
		r.cooldownMap = map[string]time.Time{}
	}
	return NewEngine(rules, slog.New(slog.NewTextHandler(io.Discard, nil))), act
}

// Only events that match a rule with an action are queued. A router's
// initial dump, thousands of events no rule acts on, used to fill the
// 1,000-slot queue and push out the one event a rule did act on.
func TestEmitQueuesOnlyEventsThatFire(t *testing.T) {
	e, _ := newPrematchEngine()
	before := droppedQueueFull(t)
	for i := 0; i < 5*internalChannelSize; i++ {
		// Every one matches the action-less rule, none the acting one.
		e.Emit(Event{Type: EventTypeNewRoute, Route: newRoute("198.51.100.0/24")})
	}
	stale := newRoute("192.0.2.0/24")
	stale.Stale = true
	e.Emit(Event{Type: EventTypeNewRoute, Route: stale}) // a snapshot artefact fires nothing
	e.Emit(Event{Type: EventTypeNewRoute, Route: newRoute("192.0.2.0/25")})

	if got := len(e.eventCh); got != 1 {
		t.Fatalf("queue holds %d events, want 1 (the one a rule acts on)", got)
	}
	ev := <-e.eventCh
	if ev.Route.Prefix.String() != "192.0.2.0/25" || len(ev.targets) != 2 || ev.targets[0] || !ev.targets[1] {
		t.Errorf("queued %s with targets %v, want 192.0.2.0/25 to rule 1 only", ev.Route.Prefix, ev.targets)
	}
	if got := droppedQueueFull(t) - before; got != 0 {
		t.Errorf("raven_events_dropped_total{queue_full} rose by %v, want 0", got)
	}
}

// A full queue still drops, and each drop is counted.
func TestEmitCountsQueueFullDrops(t *testing.T) {
	e, _ := newPrematchEngine()
	before := droppedQueueFull(t)
	for i := 0; i < internalChannelSize+3; i++ {
		e.Emit(Event{Type: EventTypeNewRoute, Route: newRoute("192.0.2.0/24")})
	}
	if got := droppedQueueFull(t) - before; got != 3 {
		t.Errorf("raven_events_dropped_total{queue_full} rose by %v, want 3", got)
	}
}

// Run delivers a pre-matched event to the rules Emit matched it to, without
// asking any trigger again.
func TestRunDeliversPrematchedEvents(t *testing.T) {
	act := &countAction{wg: &sync.WaitGroup{}}
	trig := &countingTrigger{PrefixTrigger: PrefixTrigger{Supernet: netip.MustParsePrefix("192.0.2.0/24")}}
	other := &countAction{}
	rules := []*Rule{
		{Name: "acts", Trigger: trig, Actions: []Action{act}},
		{Name: "elsewhere", Trigger: &PrefixTrigger{Supernet: netip.MustParsePrefix("203.0.113.0/24")}, Actions: []Action{other}},
	}
	for _, r := range rules {
		r.log = slog.New(slog.NewTextHandler(io.Discard, nil))
		r.cooldownMap = map[string]time.Time{}
	}
	e := NewEngine(rules, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx, nil); close(done) }()

	act.wg.Add(2)
	e.Emit(Event{Type: EventTypeNewRoute, Route: newRoute("192.0.2.0/24")})
	e.Emit(Event{Type: EventTypeNewRoute, Route: newRoute("192.0.2.128/25")})
	e.Emit(Event{Type: EventTypeNewRoute, Route: newRoute("198.51.100.0/24")})
	act.wg.Wait()
	cancel()
	<-done

	if got := act.count(); got != 2 {
		t.Errorf("action ran %d times, want 2", got)
	}
	if got := other.count(); got != 0 {
		t.Errorf("unmatched rule's action ran %d times, want 0", got)
	}
	if got := trig.count(); got != 3 {
		t.Errorf("trigger asked %d times, want 3 (once per event, in Emit)", got)
	}
}
