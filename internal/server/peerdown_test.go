package server

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/events"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/metrics"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

const rdMobile = 0x0000_fde8_00000064 // 65000:100, internet-mobile

var (
	pdPeer = netip.MustParseAddr("10.20.0.5")
	pdZero = netip.IPv4Unspecified()
)

// newPeerDownServer is a server with the VRF internet-mobile, two peer
// groups that both match pdPeer in it, and an event engine with no rules:
// emitted events are recorded (testEmitted) whether or not a rule matches.
func newPeerDownServer(t *testing.T) (*Server, *[]events.Event) {
	t.Helper()
	s, err := New(&config.Config{Validation: config.ValidationConfig{ROV: true},
		VRFs: []config.VRFConfig{{Name: "internet-mobile", RDs: []string{"65000:100"}}},
		PeerGroups: []config.PeerGroupConfig{
			{Name: "mobile-vrf", Match: scope.Config{VRFs: []string{"internet-mobile"}}},
			{Name: "customers", Match: scope.Config{Peers: []string{"10.20.0.0/16"}}},
			{Name: "upe-routers", Match: scope.Config{Routers: []string{"192.0.2.0/24"}}},
		}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.eventEngine = events.NewEngine(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var got []events.Event
	s.testEmitted = func(ev events.Event) { got = append(got, ev) }
	return s, &got
}

// pdRoute is route i of peer in instance rd and RIB rib, on routerA.
func pdRoute(peer netip.Addr, rd uint64, rib types.RIBType, i int) types.Route {
	r := types.Route{Router: routerA, PeerDistinguisher: rd, PeerType: types.PeerTypeRD, PeerAddr: peer, PeerASN: 64530,
		Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, byte(i), 0}), 24), ASPath: []uint32{64530}, RIBType: rib}
	if rd == 0 {
		r.PeerType = types.PeerTypeGlobal
	}
	if rib == types.LocRIB {
		r.PeerType, r.PeerASN, r.ASPath = types.PeerTypeLocRIB, 64496, []uint32{64530}
	}
	if i == 0 {
		r.Prefix = netip.MustParsePrefix("0.0.0.0/0")
	}
	return r
}

func ofType(evs []events.Event, typ events.EventType) []events.Event {
	var out []events.Event
	for _, ev := range evs {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

// A BMP Peer Down emits one peer_down event for the peer instance, with
// the instance's router, sysName, peer, AS, RD, VRF, peer type and groups
// and the routes it removed, Adj-RIB-Out not counted. It is emitted in
// stream order, as the withdrawal is applied: before the routes are gone.
func TestPeerDownEvent(t *testing.T) {
	s, got := newPeerDownServer(t)
	n := uint64(0)
	add := func(r types.Route) { n++; s.ingestRoute(r, 1, n) }
	for i := range 4 {
		add(pdRoute(pdPeer, rdMobile, types.AdjRIBInPre, i))
	}
	add(pdRoute(pdPeer, rdMobile, types.AdjRIBInPost, 0))
	add(pdRoute(pdPeer, rdMobile, types.AdjRIBOutPre, 0))
	add(pdRoute(pdPeer, rdMobile, types.AdjRIBOutPre, 1))
	*got = nil

	s.ingestWithdrawal(types.Withdrawal{Router: routerA, RouterName: "upe-1", PeerDistinguisher: rdMobile, PeerAddr: pdPeer,
		RIBType: types.AdjRIBInPre, WithdrawAll: true, PeerASN: 64530, PeerType: types.PeerTypeRD}, 1)
	if len(*got) != 1 {
		t.Fatalf("emitted %d events, want one peer_down", len(*got))
	}
	if s.table.Count() != 7 {
		t.Errorf("table holds %d routes when the event is emitted, want all 7: the event goes out at detach time", s.table.Count())
	}
	ev := (*got)[0]
	pd := ev.PeerDown
	if ev.Type != events.EventTypePeerDown || pd == nil || ev.Route != nil {
		t.Fatalf("event %s, PeerDown %v, Route %v", ev.Type, pd, ev.Route)
	}
	want := events.PeerDown{Router: routerA, Peer: pdPeer, PeerASN: 64530, Distinguisher: rdMobile, PeerType: types.PeerTypeRD,
		Cause: events.PeerDownCausePeerDown, Routes: 5}
	if *pd != want {
		t.Errorf("PeerDown = %+v, want %+v", *pd, want)
	}
	if ev.VRF != "internet-mobile" || ev.RouterName != "upe-1" || ev.RouterID != routerA.String() || ev.Source != events.SourceBMP {
		t.Errorf("VRF %q RouterName %q RouterID %q Source %q", ev.VRF, ev.RouterName, ev.RouterID, ev.Source)
	}
	if !slices.Equal(ev.PeerGroups, []string{"mobile-vrf", "customers", "upe-routers"}) {
		t.Errorf("PeerGroups = %v, want all three", ev.PeerGroups)
	}
	applyRemovals(s)
	if s.table.Count() != 0 {
		t.Errorf("table holds %d routes after the removal", s.table.Count())
	}

	// A Peer Down of a peer with no routes left still says the peer went
	// down, from its per-peer header.
	*got = nil
	s.ingestWithdrawal(types.Withdrawal{Router: routerA, PeerDistinguisher: 0, PeerAddr: netip.MustParseAddr("10.30.0.1"),
		RIBType: types.AdjRIBInPre, WithdrawAll: true, PeerASN: 64999, PeerType: types.PeerTypeGlobal}, 1)
	if len(*got) != 1 || (*got)[0].PeerDown.Routes != 0 || (*got)[0].PeerDown.PeerASN != 64999 || (*got)[0].VRF != "global" ||
		!slices.Equal((*got)[0].PeerGroups, []string{"upe-routers"}) {
		t.Errorf("empty Peer Down emitted %+v", *got)
	}

	// A Peer Down for the peer's Adj-RIB-Out (O flag) emits nothing, as a
	// single Adj-RIB-Out withdrawal does not.
	*got = nil
	add(pdRoute(pdPeer, rdMobile, types.AdjRIBOutPre, 2))
	*got = nil
	s.ingestWithdrawal(types.Withdrawal{Router: routerA, PeerDistinguisher: rdMobile, PeerAddr: pdPeer,
		RIBType: types.AdjRIBOutPre, WithdrawAll: true, PeerASN: 64530, PeerType: types.PeerTypeRD}, 1)
	if len(*got) != 0 {
		t.Errorf("Adj-RIB-Out Peer Down emitted %+v", *got)
	}
}

// A Loc-RIB instance's Peer Down emits a peer_down (RFC 9069): on a router
// that exports only its Loc-RIB it is the only sign the VRF's table is
// gone. Its groups are those that match it on router and VRF.
func TestLocRIBPeerDownEvent(t *testing.T) {
	s, got := newPeerDownServer(t)
	for i := range 3 {
		s.ingestRoute(pdRoute(pdZero, rdMobile, types.LocRIB, i), 1, uint64(i+1))
	}
	*got = nil
	s.ingestWithdrawal(types.Withdrawal{Router: routerA, PeerDistinguisher: rdMobile, PeerAddr: pdZero,
		RIBType: types.LocRIB, WithdrawAll: true, PeerASN: 64496, PeerType: types.PeerTypeLocRIB}, 1)
	if len(*got) != 1 {
		t.Fatalf("emitted %d events, want one peer_down", len(*got))
	}
	ev := (*got)[0]
	if pd := ev.PeerDown; pd.Routes != 3 || pd.PeerType != types.PeerTypeLocRIB || pd.Peer != pdZero || pd.PeerASN != 64496 ||
		ev.VRF != "internet-mobile" || !slices.Equal(ev.PeerGroups, []string{"mobile-vrf", "upe-routers"}) {
		t.Errorf("Loc-RIB peer_down %+v %+v", ev, *pd)
	}
}

// The end of a BMP session emits one peer_down per peer instance the
// session owned routes of, Adj-RIB-Out-only instances excepted; the end of
// a superseded session (the router reconnected) does too, as
// session_superseded.
func TestSessionEndPeerDownEvents(t *testing.T) {
	s, got := newPeerDownServer(t)
	n := uint64(0)
	add := func(r types.Route, session uint64) { n++; s.ingestRoute(r, session, n) }
	other := netip.MustParseAddr("10.20.0.6")
	for i := range 3 {
		add(pdRoute(pdPeer, rdMobile, types.AdjRIBInPre, i), 1)
	}
	add(pdRoute(pdPeer, rdMobile, types.AdjRIBOutPre, 0), 1)
	add(pdRoute(other, 0, types.AdjRIBInPre, 1), 1)
	add(pdRoute(netip.MustParseAddr("10.20.0.7"), 0, types.AdjRIBOutPre, 1), 1) // Adj-RIB-Out only
	add(pdRoute(pdZero, rdMobile, types.LocRIB, 0), 1)
	add(pdRoute(netip.MustParseAddr("10.40.0.1"), 0, types.AdjRIBInPre, 0), 2) // another session's
	*got = nil

	s.applyWithdrawal(types.Withdrawal{SessionEnd: true, Router: routerA, RouterName: "upe-1"}, 1, false)
	evs := ofType(*got, events.EventTypePeerDown)
	if len(evs) != 3 || len(*got) != 3 {
		t.Fatalf("emitted %d events (%d peer_down), want 3 peer_down", len(*got), len(evs))
	}
	type inst struct {
		peer   netip.Addr
		vrf    string
		routes int
	}
	want := []inst{{other, "global", 1}, {pdZero, "internet-mobile", 1}, {pdPeer, "internet-mobile", 3}}
	for i, ev := range evs {
		pd := ev.PeerDown
		if (inst{pd.Peer, ev.VRF, pd.Routes}) != want[i] || pd.Cause != events.PeerDownCauseSessionEnd || ev.RouterName != "upe-1" {
			t.Errorf("peer_down %d: %+v vrf %q name %q, want %+v from a session end", i, *pd, ev.VRF, ev.RouterName, want[i])
		}
	}
	applyRemovals(s)

	// Session 2 superseded: its peer still had a route, so its end emits a
	// session_superseded peer_down.
	*got = nil
	s.applyWithdrawal(types.Withdrawal{SessionEnd: true, Router: routerA}, 2, true)
	applyRemovals(s)
	if len(*got) != 1 || (*got)[0].PeerDown.Cause != events.PeerDownCauseSessionSuperseded || (*got)[0].PeerDown.Routes != 1 ||
		s.table.Count() != 0 {
		t.Errorf("superseded session end: %+v, %d routes left; want one session_superseded peer_down and none", *got, s.table.Count())
	}
}

// Through ingestLoop: a router reconnects. The old session had peers A and
// B; the new one reports only A, re-announcing all of A's routes. When the
// old session ends, B's routes go, with exactly one peer_down, for B, as
// session_superseded, counting B's routes; A, whose routes all moved to the
// new session, gets none. ingestLoop knows the session was superseded,
// though acceptEvent forgets it as its end arrives.
func TestSupersededSessionEndThroughIngestLoop(t *testing.T) {
	s, _ := newPeerDownServer(t)
	var mu sync.Mutex
	var got []events.Event
	s.testEmitted = func(ev events.Event) {
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
	}
	close(s.rtrReady)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.ingestLoop(ctx)

	peerA, peerB := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")
	announce(s, sessA, peerA, 0, 1)
	announce(s, sessA, peerB, 0, 1, 2)
	s.ingestCh <- types.IngestEvent{Session: sessA, Superseded: true}
	announce(s, sessB, peerA, 0, 1) // the new session reports A only
	sessionEnd(s, sessA)
	drain(t, s)

	mu.Lock()
	pds := ofType(got, events.EventTypePeerDown)
	mu.Unlock()
	if len(pds) != 1 {
		t.Fatalf("old session's end emitted %d peer_down events %+v, want exactly one, for B", len(pds), pds)
	}
	if pd := pds[0].PeerDown; pd.Peer != peerB || pd.Cause != events.PeerDownCauseSessionSuperseded || pd.Routes != 3 {
		t.Errorf("peer_down %+v, want B with cause session_superseded and 3 routes", *pd)
	}
	if lookup(s, peerA, 0) == nil || lookup(s, peerA, 1) == nil || lookup(s, peerB, 0) != nil {
		t.Error("the old session's end did not keep A's re-announced routes and remove B's")
	}

	// The new session's own end is a plain session end.
	sessionEnd(s, sessB)
	drain(t, s)
	mu.Lock()
	defer mu.Unlock()
	pds = ofType(got, events.EventTypePeerDown)
	if len(pds) != 2 || pds[1].PeerDown.Peer != peerA || pds[1].PeerDown.Cause != events.PeerDownCauseSessionEnd || pds[1].PeerDown.Routes != 2 {
		t.Errorf("new session's end: peer_downs %+v, want A, session_end, 2 routes", pds)
	}
}

// Route events carry the router's sysName and the peer's groups, for the
// router and peer_group conditions; a peer in several groups has them all.
func TestRouteEventsCarryGroupsAndSysName(t *testing.T) {
	s, got := newPeerDownServer(t)
	s.ingestRoute(pdRoute(pdPeer, rdMobile, types.AdjRIBInPre, 0), 1, 1)
	s.ingestRoute(pdRoute(netip.MustParseAddr("10.30.0.1"), 0, types.AdjRIBInPre, 1), 1, 2)
	if len(*got) != 2 {
		t.Fatalf("emitted %d events", len(*got))
	}
	if g := (*got)[0].PeerGroups; !slices.Equal(g, []string{"mobile-vrf", "customers", "upe-routers"}) {
		t.Errorf("VRF peer's groups %v", g)
	}
	if g := (*got)[1].PeerGroups; !slices.Equal(g, []string{"upe-routers"}) {
		t.Errorf("global peer's groups %v", g)
	}
	// No BMP session here, so no sysName.
	if (*got)[0].RouterName != "" {
		t.Errorf("RouterName %q with no session", (*got)[0].RouterName)
	}
}

// peer_down is not RTR-sourced: a Peer Down applied while a revalidation
// pass's RTR batch is open, and past the bulk threshold, goes to the event
// engine at once, and is neither held nor counted by the batch.
func TestRTRBulkGuardDoesNotHoldPeerDownInServe(t *testing.T) {
	s, got := newPeerDownServer(t)
	eng, _, err := events.BuildEngine(config.EventsConfig{RTRBulkThreshold: 1, Rules: []config.RuleConfig{{
		Name:    "mobile",
		Trigger: config.TriggerConfig{Type: "vrf", VRFs: []string{"internet-mobile"}},
		Actions: []config.ActionConfig{{Type: "log"}},
	}}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.eventEngine = eng
	for i := range 4 {
		s.ingestRoute(pdRoute(pdPeer, rdMobile, types.AdjRIBInPre, i), 1, uint64(i+1))
	}
	*got = nil

	s.startRTRBatch([]rtrUpdate{{cache: "cache", serial: 9}})
	for i := range 3 { // RTR changes the rule matches: past the threshold of 1
		r := pdRoute(pdPeer, rdMobile, types.AdjRIBInPre, i)
		old := s.table.Get(r.Key())
		upd := *old
		upd.SecurityPosture = types.PostureOriginInvalid
		s.publishChange(old, &upd, metrics.SourceRTR)
	}
	s.ingestWithdrawal(types.Withdrawal{Router: routerA, PeerDistinguisher: rdMobile, PeerAddr: pdPeer,
		RIBType: types.AdjRIBInPre, WithdrawAll: true, PeerASN: 64530, PeerType: types.PeerTypeRD}, 1)
	if pds := ofType(*got, events.EventTypePeerDown); len(pds) != 1 || pds[0].PeerDown.Routes != 4 || pds[0].Source != events.SourceBMP {
		t.Fatalf("emitted %+v while the batch is open, want the peer_down at once", *got)
	}
	if s.rtrBatch.Routes() != 3 || s.rtrBatch.Changes() != 3 {
		t.Errorf("batch counts %d matched, %d changes, want 3 and 3", s.rtrBatch.Routes(), s.rtrBatch.Changes())
	}
	s.flushRTRBatch()
	if got := ofType(*got, events.EventTypePostureChange); len(got) != 0 {
		t.Errorf("%d RTR route events emitted past the threshold, want them suppressed", len(got))
	}
	if got := ofType(*got, events.EventTypeRTRBulkChange); len(got) != 1 {
		t.Errorf("%d rtr_bulk_change events, want 1", len(got))
	}
}
