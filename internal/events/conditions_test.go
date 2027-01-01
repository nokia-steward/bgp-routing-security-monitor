package events

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Event conditions: the prefix trigger's match, and the event, vrf,
// peer_group, router and peer triggers, not, and peer_down events.

const (
	rdMobile = 0x0000_fde8_00000064 // 65000:100, the VRF internet-mobile below
	rdOther  = 0x0000_fde8_0000012c // 65000:300, which no VRF names
)

var (
	condRouter = netip.MustParseAddr("192.0.2.1")
	condPeer   = netip.MustParseAddr("10.20.0.5")
)

// routeEvent is an event of type typ about prefix from condPeer on
// condRouter (sysName upe-1), in the instance rd named vrf, the peer in
// groups.
func routeEvent(typ EventType, prefix string, rd uint64, vrf string, groups ...string) Event {
	return Event{Type: typ, Source: SourceBMP, VRF: vrf, RouterName: "upe-1", PeerGroups: groups,
		Route: &types.Route{Router: condRouter, PeerDistinguisher: rd, PeerType: peerTypeOf(rd), PeerAddr: condPeer,
			PeerASN: 64530, Prefix: netip.MustParsePrefix(prefix), ASPath: []uint32{64530}, RIBType: types.AdjRIBInPre}}
}

// peerDownEvent is condPeer's peer_down on condRouter, in the instance rd
// named vrf, the peer in groups.
func peerDownEvent(rd uint64, vrf string, groups ...string) Event {
	return Event{Type: EventTypePeerDown, Source: SourceBMP, VRF: vrf, RouterName: "upe-1", PeerGroups: groups,
		RouterID: condRouter.String(),
		PeerDown: &PeerDown{Router: condRouter, Peer: condPeer, PeerASN: 64530, Distinguisher: rd, PeerType: peerTypeOf(rd),
			Cause: PeerDownCausePeerDown, Routes: 3}}
}

func testLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func peerTypeOf(rd uint64) uint8 {
	if rd == 0 {
		return types.PeerTypeGlobal
	}
	return types.PeerTypeRD
}

func mustTrigger(t *testing.T, tc config.TriggerConfig) Trigger {
	t.Helper()
	tr, err := buildTrigger(tc)
	if err != nil {
		t.Fatalf("buildTrigger(%+v): %v", tc, err)
	}
	return tr
}

// match: exact keeps 0.0.0.0/0 and ::/0 to the default routes themselves;
// match: longer, the default and the earlier behaviour, matches every route
// of the family.
func TestPrefixTriggerMatchExactAndLonger(t *testing.T) {
	defaults := []string{"0.0.0.0/0", "::/0"}
	for _, tc := range []struct {
		name   string
		cfg    config.TriggerConfig
		prefix string
		want   bool
	}{
		{"exact: IPv4 default", config.TriggerConfig{Prefixes: defaults, Match: "exact"}, "0.0.0.0/0", true},
		{"exact: IPv6 default", config.TriggerConfig{Prefixes: defaults, Match: "exact"}, "::/0", true},
		{"exact: IPv4 /8", config.TriggerConfig{Prefixes: defaults, Match: "exact"}, "10.0.0.0/8", false},
		{"exact: IPv4 /1", config.TriggerConfig{Prefixes: defaults, Match: "exact"}, "0.0.0.0/1", false},
		{"exact: IPv6 /3", config.TriggerConfig{Prefixes: defaults, Match: "exact"}, "2000::/3", false},
		{"exact: only the IPv4 default given, IPv6 default", config.TriggerConfig{Prefix: "0.0.0.0/0", Match: "exact"}, "::/0", false},
		{"longer: IPv4 default", config.TriggerConfig{Prefixes: defaults, Match: "longer"}, "0.0.0.0/0", true},
		{"longer: IPv4 /24", config.TriggerConfig{Prefixes: defaults, Match: "longer"}, "192.0.2.0/24", true},
		{"longer: IPv6 /48", config.TriggerConfig{Prefixes: defaults, Match: "longer"}, "2001:db8::/48", true},
		{"default is longer", config.TriggerConfig{Prefix: "0.0.0.0/0"}, "192.0.2.0/24", true},
		{"default is longer, not the other family", config.TriggerConfig{Prefix: "0.0.0.0/0"}, "2001:db8::/48", false},
		{"exact: a /24", config.TriggerConfig{Prefix: "192.0.2.0/24", Match: "exact"}, "192.0.2.0/24", true},
		{"exact: its /25", config.TriggerConfig{Prefix: "192.0.2.0/24", Match: "exact"}, "192.0.2.0/25", false},
		{"longer: its /25", config.TriggerConfig{Prefix: "192.0.2.0/24"}, "192.0.2.0/25", true},
		{"longer: not its /23", config.TriggerConfig{Prefix: "192.0.2.0/24"}, "192.0.2.0/23", false},
		{"exact: host bits masked", config.TriggerConfig{Prefix: "192.0.2.7/24", Match: "exact"}, "192.0.2.0/24", true},
		{"prefix and prefixes together", config.TriggerConfig{Prefix: "198.51.100.0/24", Prefixes: []string{"192.0.2.0/24"}}, "198.51.100.0/25", true},
	} {
		tc.cfg.Type = "prefix"
		tr := mustTrigger(t, tc.cfg)
		if got := tr.Matches(routeEvent(EventTypeNewRoute, tc.prefix, 0, "global")); got != tc.want {
			t.Errorf("%s: Matches(%s) = %v, want %v", tc.name, tc.prefix, got, tc.want)
		}
	}
	// A PrefixTrigger built by hand with Supernet still works, Exact too.
	hand := &PrefixTrigger{Supernet: netip.MustParsePrefix("0.0.0.0/0"), Exact: true}
	if !hand.Matches(routeEvent(EventTypeNewRoute, "0.0.0.0/0", 0, "global")) ||
		hand.Matches(routeEvent(EventTypeNewRoute, "10.0.0.0/8", 0, "global")) {
		t.Error("Supernet with Exact does not match the default route alone")
	}
}

func TestBuildTriggerErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  config.TriggerConfig
		want string
	}{
		{"prefix: none", config.TriggerConfig{Type: "prefix"}, "requires a non-empty prefix"},
		{"prefix: bad match", config.TriggerConfig{Type: "prefix", Prefix: "0.0.0.0/0", Match: "equal"}, `match must be "longer" or "exact"`},
		{"prefix: bad prefix in prefixes", config.TriggerConfig{Type: "prefix", Prefixes: []string{"0.0.0.0/0", "::/129"}}, `invalid prefix "::/129"`},
		{"event: none", config.TriggerConfig{Type: "event"}, "requires at least one event"},
		{"event: unknown", config.TriggerConfig{Type: "event", Events: []string{"announce", "new_route"}}, `unknown event "new_route"`},
		{"vrf: none", config.TriggerConfig{Type: "vrf"}, "vrf trigger requires at least one value in vrfs"},
		{"vrf: bad name", config.TriggerConfig{Type: "vrf", VRFs: []string{"65000:100"}}, "vrf trigger: vrfs: invalid VRF name"},
		{"peer_group: none", config.TriggerConfig{Type: "peer_group"}, "peer_group trigger requires at least one value in peer_groups"},
		{"router: none", config.TriggerConfig{Type: "router"}, "router trigger requires"},
		{"router: bad", config.TriggerConfig{Type: "router", Routers: []string{"10.0.0.0/33"}}, "router trigger: routers:"},
		{"peer: none", config.TriggerConfig{Type: "peer"}, "peer trigger requires"},
		{"peer: a sysName", config.TriggerConfig{Type: "peer", Peers: []string{"upe-1"}}, "peer trigger: peers:"},
		{"not: none", config.TriggerConfig{Type: "compound", Operator: "not"}, "requires at least one sub-trigger"},
		{"not: two", config.TriggerConfig{Type: "compound", Operator: "not", Triggers: []config.TriggerConfig{
			{Type: "cache_unhealthy"}, {Type: "cache_unhealthy"}}}, `"not" takes exactly one sub-trigger, got 2`},
		{"unknown operator", config.TriggerConfig{Type: "compound", Operator: "xor", Triggers: []config.TriggerConfig{
			{Type: "cache_unhealthy"}}}, `must be "and", "or" or "not"`},
		{"nested error", config.TriggerConfig{Type: "compound", Operator: "and", Triggers: []config.TriggerConfig{
			{Type: "event", Events: []string{"announce"}}, {Type: "event", Events: []string{"down"}}}}, `sub-trigger[1]: event trigger: unknown event "down"`},
	} {
		_, err := buildTrigger(tc.cfg)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to contain %q", tc.name, err, tc.want)
		}
	}
	// An unknown event name stops the engine from being built, so raven
	// serve does not start.
	_, _, err := BuildEngine(config.EventsConfig{Rules: []config.RuleConfig{{Name: "r",
		Trigger: config.TriggerConfig{Type: "event", Events: []string{"peerdown"}}}}}, testLogger())
	if err == nil || !strings.Contains(err.Error(), `rule "r": trigger: event trigger: unknown event "peerdown"`) {
		t.Errorf("BuildEngine = %v", err)
	}
}

// The event trigger names new_route announce, posture_change update,
// route_withdraw withdraw, and peer_down.
func TestEventTrigger(t *testing.T) {
	for _, tc := range []struct {
		names []string
		typ   EventType
		want  bool
	}{
		{[]string{"announce"}, EventTypeNewRoute, true},
		{[]string{"announce"}, EventTypePostureChange, false},
		{[]string{"update"}, EventTypePostureChange, true},
		{[]string{"update"}, EventTypeNewRoute, false},
		{[]string{"withdraw"}, EventTypeRouteWithdraw, true},
		{[]string{"withdraw"}, EventTypePeerDown, false},
		{[]string{"peer_down"}, EventTypePeerDown, true},
		{[]string{"peer_down"}, EventTypeRouteWithdraw, false},
		{[]string{"announce", "withdraw"}, EventTypeRouteWithdraw, true},
		{[]string{"announce", "update", "withdraw", "peer_down"}, EventTypeCacheUnhealthy, false},
		{[]string{"announce", "update", "withdraw", "peer_down"}, EventTypeRTRBulkChange, false},
	} {
		tr := mustTrigger(t, config.TriggerConfig{Type: "event", Events: tc.names})
		ev := routeEvent(tc.typ, "192.0.2.0/24", 0, "global")
		switch tc.typ {
		case EventTypePeerDown:
			ev = peerDownEvent(0, "global")
		case EventTypeCacheUnhealthy, EventTypeRTRBulkChange:
			ev = Event{Type: tc.typ}
		}
		if got := tr.Matches(ev); got != tc.want {
			t.Errorf("events %v: Matches(%s) = %v, want %v", tc.names, tc.typ, got, tc.want)
		}
	}
}

// The vrf, peer_group, router and peer triggers match a route event's
// peer instance and a peer_down event's, and never an event that has
// neither.
func TestScopeTriggers(t *testing.T) {
	global := routeEvent(EventTypeNewRoute, "0.0.0.0/0", 0, "global", "dia")
	mobile := routeEvent(EventTypeRouteWithdraw, "0.0.0.0/0", rdMobile, "internet-mobile", "dia", "vpn-default-only")
	unnamed := routeEvent(EventTypePostureChange, "0.0.0.0/0", rdOther, "")
	downMobile := peerDownEvent(rdMobile, "internet-mobile", "vpn-default-only")
	downGlobal := peerDownEvent(0, "global")
	locRIB := routeEvent(EventTypeNewRoute, "0.0.0.0/0", 0, "global")
	locRIB.Route.PeerAddr, locRIB.Route.RIBType, locRIB.Route.PeerType = netip.IPv4Unspecified(), types.LocRIB, types.PeerTypeLocRIB
	cache := Event{Type: EventTypeCacheUnhealthy, CacheName: "c", RouterName: "upe-1", VRF: "global"}
	stale := Event{Type: EventTypeRTRStale, CacheName: "c"}
	all := []Event{global, mobile, unnamed, downMobile, downGlobal, locRIB, cache, stale}
	names := []string{"global", "mobile", "unnamed", "downMobile", "downGlobal", "locRIB", "cache", "stale"}
	for _, tc := range []struct {
		name string
		cfg  config.TriggerConfig
		want []string // the events of all that match
	}{
		{"vrf global", config.TriggerConfig{Type: "vrf", VRFs: []string{"global"}}, []string{"global", "downGlobal", "locRIB"}},
		{"vrf named", config.TriggerConfig{Type: "vrf", VRFs: []string{"internet-mobile"}}, []string{"mobile", "downMobile"}},
		{"vrf unnamed", config.TriggerConfig{Type: "vrf", VRFs: []string{"unnamed"}}, []string{"unnamed"}},
		{"peer_group dia", config.TriggerConfig{Type: "peer_group", PeerGroups: []string{"dia"}}, []string{"global", "mobile"}},
		// mobile's peer is in two groups: naming either one matches it.
		{"peer_group second of two", config.TriggerConfig{Type: "peer_group", PeerGroups: []string{"vpn-default-only"}}, []string{"mobile", "downMobile"}},
		{"peer_group none matches", config.TriggerConfig{Type: "peer_group", PeerGroups: []string{"transit"}}, nil},
		{"router sysName glob", config.TriggerConfig{Type: "router", Routers: []string{"upe-*"}}, []string{"global", "mobile", "unnamed", "downMobile", "downGlobal", "locRIB"}},
		{"router sysName miss", config.TriggerConfig{Type: "router", Routers: []string{"pe-*"}}, nil},
		{"router address", config.TriggerConfig{Type: "router", Routers: []string{"192.0.2.1"}}, []string{"global", "mobile", "unnamed", "downMobile", "downGlobal", "locRIB"}},
		{"router CIDR miss", config.TriggerConfig{Type: "router", Routers: []string{"198.51.100.0/24"}}, nil},
		{"peer address", config.TriggerConfig{Type: "peer", Peers: []string{"10.20.0.5"}}, []string{"global", "mobile", "unnamed", "downMobile", "downGlobal"}},
		{"peer CIDR", config.TriggerConfig{Type: "peer", Peers: []string{"10.20.0.0/16"}}, []string{"global", "mobile", "unnamed", "downMobile", "downGlobal"}},
		{"peer IPv4-mapped", config.TriggerConfig{Type: "peer", Peers: []string{"::ffff:10.20.0.5"}}, []string{"global", "mobile", "unnamed", "downMobile", "downGlobal"}},
		{"peer miss", config.TriggerConfig{Type: "peer", Peers: []string{"10.30.0.0/16"}}, nil},
	} {
		tr := mustTrigger(t, tc.cfg)
		for i, ev := range all {
			want := false
			for _, w := range tc.want {
				want = want || w == names[i]
			}
			if got := tr.Matches(ev); got != want {
				t.Errorf("%s: Matches(%s) = %v, want %v", tc.name, names[i], got, want)
			}
		}
	}
}

// A router sysName condition needs the sysName: before the router's
// Initiation it matches by address only.
func TestRouterTriggerUnknownSysName(t *testing.T) {
	ev := routeEvent(EventTypeNewRoute, "0.0.0.0/0", 0, "global")
	ev.RouterName = ""
	if mustTrigger(t, config.TriggerConfig{Type: "router", Routers: []string{"*"}}).Matches(ev) {
		t.Error("sysName glob matched a router with no known sysName")
	}
	if !mustTrigger(t, config.TriggerConfig{Type: "router", Routers: []string{"192.0.2.0/24"}}).Matches(ev) {
		t.Error("CIDR did not match the router's address")
	}
}

// not matches what its sub-trigger applies to and does not match: a not
// around a route condition never matches a peer_down or RTR cache event.
func TestNotTrigger(t *testing.T) {
	notDefault := config.TriggerConfig{Type: "compound", Operator: "not", Triggers: []config.TriggerConfig{
		{Type: "prefix", Prefixes: []string{"0.0.0.0/0", "::/0"}, Match: "exact"}}}
	notGlobal := config.TriggerConfig{Type: "compound", Operator: "not", Triggers: []config.TriggerConfig{
		{Type: "vrf", VRFs: []string{"global"}}}}
	notAnnounce := config.TriggerConfig{Type: "compound", Operator: "not", Triggers: []config.TriggerConfig{
		{Type: "event", Events: []string{"announce"}}}}
	notCache := config.TriggerConfig{Type: "compound", Operator: "not", Triggers: []config.TriggerConfig{{Type: "cache_unhealthy"}}}
	notNot := config.TriggerConfig{Type: "compound", Operator: "not", Triggers: []config.TriggerConfig{notGlobal}}
	// Withdrawals of anything but a default, in a VRF other than global.
	combined := config.TriggerConfig{Type: "compound", Operator: "and", Triggers: []config.TriggerConfig{
		notDefault, notGlobal, {Type: "event", Events: []string{"withdraw"}}}}
	// not around an and with a route condition does not apply to peer_down.
	notAnd := config.TriggerConfig{Type: "compound", Operator: "not", Triggers: []config.TriggerConfig{
		{Type: "compound", Operator: "and", Triggers: []config.TriggerConfig{
			{Type: "prefix", Prefix: "0.0.0.0/0", Match: "exact"}, {Type: "vrf", VRFs: []string{"global"}}}}}}

	def := routeEvent(EventTypeNewRoute, "0.0.0.0/0", 0, "global")
	more := routeEvent(EventTypeNewRoute, "192.0.2.0/24", 0, "global")
	wdMobile := routeEvent(EventTypeRouteWithdraw, "192.0.2.0/24", rdMobile, "internet-mobile")
	wdMobileDef := routeEvent(EventTypeRouteWithdraw, "0.0.0.0/0", rdMobile, "internet-mobile")
	down := peerDownEvent(rdMobile, "internet-mobile")
	cache := Event{Type: EventTypeCacheUnhealthy, CacheName: "c"}
	for _, tc := range []struct {
		name string
		cfg  config.TriggerConfig
		ev   Event
		want bool
	}{
		{"not default: default", notDefault, def, false},
		{"not default: /24", notDefault, more, true},
		{"not default: peer_down", notDefault, down, false},
		{"not default: cache_unhealthy", notDefault, cache, false},
		{"not global: global route", notGlobal, more, false},
		{"not global: VRF route", notGlobal, wdMobile, true},
		{"not global: VRF peer_down", notGlobal, down, true},
		{"not global: cache_unhealthy", notGlobal, cache, false},
		{"not announce: withdraw", notAnnounce, wdMobile, true},
		{"not announce: announce", notAnnounce, def, false},
		{"not announce: peer_down", notAnnounce, down, true},
		{"not announce: cache_unhealthy", notAnnounce, cache, false},
		{"not cache_unhealthy: cache_unhealthy", notCache, cache, false},
		{"not cache_unhealthy: route", notCache, more, true},
		{"not not global: global", notNot, more, true},
		{"not not global: VRF", notNot, wdMobile, false},
		{"combined: VRF /24 withdrawn", combined, wdMobile, true},
		{"combined: VRF default withdrawn", combined, wdMobileDef, false},
		{"combined: VRF peer_down", combined, down, false},
		{"not and: VRF route", notAnd, wdMobile, true},
		{"not and: global default", notAnd, def, false},
		{"not and: peer_down", notAnd, down, false},
	} {
		if got := mustTrigger(t, tc.cfg).Matches(tc.ev); got != tc.want {
			t.Errorf("%s: Matches = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Route conditions never match a peer_down event, even one that (wrongly)
// carries a route that would match: they check the event's type, so the
// result does not depend on Route being nil.
func TestRouteConditionsNeverMatchPeerDown(t *testing.T) {
	r := routeEvent(EventTypeNewRoute, "0.0.0.0/0", 0, "global").Route
	r.ROV.MatchedVRPs = []types.VRP{{ASN: 64511}}
	route := Event{Type: EventTypePostureChange, Route: r, OldPosture: types.PostureSecured, NewPosture: types.PostureOriginInvalid}
	down := peerDownEvent(0, "global")
	down.Route, down.OldPosture, down.NewPosture = r, route.OldPosture, route.NewPosture
	for _, cfg := range []config.TriggerConfig{
		{Type: "prefix", Prefix: "0.0.0.0/0"},
		{Type: "prefix", Prefix: "0.0.0.0/0", Match: "exact"},
		{Type: "rib", RIBs: []string{"adj-rib-in-pre"}},
		{Type: "posture", Postures: []string{"origin-invalid"}},
		{Type: "posture_change", Postures: []string{"origin-invalid"}},
		{Type: "asn", ASNs: []uint32{64530}},
		{Type: "asn", ASNs: []uint32{64530}, ASNMatch: "path"},
		{Type: "protected_asn", ASNs: []uint32{64511}},
	} {
		tr := mustTrigger(t, cfg)
		if !tr.Matches(route) {
			t.Errorf("%s %v: does not match the route event it is built to match", cfg.Type, cfg)
		}
		if tr.Matches(down) {
			t.Errorf("%s %v: matched a peer_down event", cfg.Type, cfg)
		}
		if tr.Matches(peerDownEvent(0, "global")) {
			t.Errorf("%s %v: matched a route-less peer_down event", cfg.Type, cfg)
		}
	}
}

// No trigger a config could hold before peer_down existed matches a
// peer_down event, so existing rules fire as they did. source: bmp in
// particular does not, though a peer_down's source is bmp.
func TestExistingTriggersIgnorePeerDown(t *testing.T) {
	down := peerDownEvent(0, "global")
	for _, cfg := range []config.TriggerConfig{
		{Type: "source", Sources: []string{"bmp"}},
		{Type: "source", Sources: []string{"bmp", "rtr"}},
		{Type: "prefix", Prefix: "0.0.0.0/0"},
		{Type: "prefix", Prefix: "::/0"},
		{Type: "posture", Postures: []string{"secured", "origin-invalid", "not-evaluated", "unverified"}},
		{Type: "rib", RIBs: []string{"adj-rib-in-pre", "adj-rib-in-post", "loc-rib", "adj-rib-out-pre", "adj-rib-out-post"}},
		{Type: "cache_unhealthy"},
		{Type: "rtr_bulk_change"},
		{Type: "rtr_stale"},
		{Type: "rtr_data_regressed"},
		{Type: "rtr_update_impact"},
		{Type: "compound", Operator: "or", Triggers: []config.TriggerConfig{
			{Type: "source", Sources: []string{"bmp"}}, {Type: "cache_unhealthy"}}},
	} {
		if mustTrigger(t, cfg).Matches(down) {
			t.Errorf("%s %+v matched a peer_down event", cfg.Type, cfg)
		}
	}
	if !mustTrigger(t, config.TriggerConfig{Type: "source", Sources: []string{"bmp"}}).Matches(routeEvent(EventTypeRouteWithdraw, "0.0.0.0/0", 0, "global")) {
		t.Error("source bmp no longer matches a BMP withdrawal")
	}
}

// Pre-matching: a peer_down event no rule with an action matches is not
// queued; one that matches is, marked for its rule.
func TestPeerDownPrematch(t *testing.T) {
	act := &countAction{}
	e := NewEngine([]*Rule{
		batchRule("no-action", &EventTrigger{Types: []EventType{EventTypePeerDown}}, 0),
		{Name: "routes-only", Trigger: mustTrigger(t, config.TriggerConfig{Type: "prefix", Prefix: "0.0.0.0/0"}), Actions: []Action{act}},
		{Name: "vrf-session-down", Trigger: mustTrigger(t, config.TriggerConfig{Type: "compound", Operator: "and",
			Triggers: []config.TriggerConfig{{Type: "vrf", VRFs: []string{"internet-mobile"}}, {Type: "event", Events: []string{"peer_down"}}}}),
			Actions: []Action{act}},
	}, testLogger())
	e.Emit(peerDownEvent(0, "global"))
	if got := len(e.eventCh); got != 0 {
		t.Fatalf("a peer_down no acting rule matches was queued (%d queued)", got)
	}
	e.Emit(peerDownEvent(rdMobile, "internet-mobile"))
	if got := len(e.eventCh); got != 1 {
		t.Fatalf("queue holds %d events, want the VRF's peer_down", got)
	}
	if ev := <-e.eventCh; ev.Type != EventTypePeerDown || len(ev.targets) != 3 || ev.targets[0] || ev.targets[1] || !ev.targets[2] {
		t.Errorf("queued %s with targets %v, want peer_down to vrf-session-down only", ev.Type, ev.targets)
	}
}

// peer_down is not RTR-sourced: the RTR bulk guard never holds it. While an
// RTR update's batch is past the threshold, suppressing the per-route
// events of a rule, a peer_down event for the same rule still goes out,
// and it does not count towards the bulk.
func TestRTRBulkGuardDoesNotHoldPeerDown(t *testing.T) {
	// One rule matches both: every event in the global table.
	rule := batchRule("global", mustTrigger(t, config.TriggerConfig{Type: "vrf", VRFs: []string{"global"}}), 1)
	e := batchEngine(2, rule)
	b := e.NewRTRBatch([]string{"cache"}, 7)
	emit, got := collect()
	for i := range 5 {
		ev := rtrChange(i, types.PostureSecured, types.PostureOriginInvalid)
		ev.VRF = "global"
		b.Add(ev)
		if i == 2 {
			e.Emit(peerDownEvent(0, "global")) // a Peer Down while the pass runs
		}
	}
	if b.Routes() != 5 || b.Changes() != 5 {
		t.Errorf("batch counts %d matched, %d changes, want 5 and 5: the peer_down is not part of it", b.Routes(), b.Changes())
	}
	if len(e.eventCh) != 1 {
		t.Fatalf("queue holds %d events, want the peer_down", len(e.eventCh))
	}
	if ev := <-e.eventCh; ev.Type != EventTypePeerDown || ev.Source != SourceBMP || len(ev.targets) != 1 || !ev.targets[0] {
		t.Errorf("queued %s (source %q) targets %v, want peer_down to the rule", ev.Type, ev.Source, ev.targets)
	}
	bulk := b.Flush(emit)
	if bulk == nil || !bulk.Bulk.Suppressed || len(*got) != 1 || (*got)[0].Type != EventTypeRTRBulkChange {
		t.Fatalf("flush emitted %d events (bulk %v), want only the rtr_bulk_change, suppressing the route events", len(*got), bulk)
	}
}

// A peer_down event reaches notification actions only: no FlowSpec, no
// enricher.
func TestPeerDownReachesNotificationActionsOnly(t *testing.T) {
	if !notificationOnly(EventTypePeerDown) {
		t.Error("peer_down is not notification-only")
	}
}

// Each peer instance going down has its own cooldown key.
func TestPeerDownCooldownKey(t *testing.T) {
	a, b := peerDownEvent(0, "global"), peerDownEvent(rdMobile, "internet-mobile")
	if cooldownKey(a) == cooldownKey(b) || cooldownKey(a) == string(EventTypePeerDown) {
		t.Errorf("cooldown keys %q and %q", cooldownKey(a), cooldownKey(b))
	}
}

// A peer_down webhook carries the instance: router, sysName, peer, peer
// AS, RD, VRF, peer type and peer groups, and the withdraw-all's cause and
// route count; it has no prefix or RIB. Route payloads gain router_name
// and peer_groups.
func TestWebhookPayloadPeerDown(t *testing.T) {
	a := &WebhookAction{ruleName: "vrf-session-down"}
	ev := peerDownEvent(rdMobile, "internet-mobile", "dia", "vpn-default-only")
	ev.PeerDown.Routes = 0 // zero is reported, not omitted
	b, err := json.Marshal(a.buildPayload(ev))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{
		"type": "peer_down", "rule_name": "vrf-session-down", "router_id": "192.0.2.1", "router_name": "upe-1",
		"peer_addr": "10.20.0.5", "peer_asn": float64(64530), "peer_distinguisher": "65000:100", "vrf": "internet-mobile",
		"peer_type": "rd", "prefix": "", "rib": "", "source": "bmp",
	} {
		if m[k] != want {
			t.Errorf("%s = %#v, want %#v", k, m[k], want)
		}
	}
	if g, _ := json.Marshal(m["peer_groups"]); string(g) != `["dia","vpn-default-only"]` {
		t.Errorf("peer_groups = %s", g)
	}
	if pd, _ := json.Marshal(m["peer_down"]); string(pd) != `{"cause":"peer_down","routes_removed":0}` {
		t.Errorf("peer_down = %s", pd)
	}

	// A route event's payload has no peer_down object, and router_name
	// and peer_groups only when known.
	b, _ = json.Marshal(a.buildPayload(routeEvent(EventTypeNewRoute, "0.0.0.0/0", 0, "global", "dia")))
	if !strings.Contains(string(b), `"router_name":"upe-1"`) || !strings.Contains(string(b), `"peer_groups":["dia"]`) ||
		strings.Contains(string(b), `"peer_down"`) {
		t.Errorf("route payload %s", b)
	}
	plain := routeEvent(EventTypeNewRoute, "0.0.0.0/0", 0, "global")
	plain.RouterName = ""
	b, _ = json.Marshal(a.buildPayload(plain))
	if strings.Contains(string(b), `"router_name"`) || strings.Contains(string(b), `"peer_groups"`) {
		t.Errorf("payload of a route with no sysName and no groups %s", b)
	}
}

// The event engine builds every trigger type config validation accepts.
func TestBuildTriggerKnowsEveryConfigType(t *testing.T) {
	for _, typ := range config.TriggerTypes() {
		if _, err := buildTrigger(config.TriggerConfig{Type: typ}); err != nil && strings.Contains(err.Error(), "unknown trigger type") {
			t.Errorf("config accepts trigger type %q, which BuildEngine does not know", typ)
		}
	}
}
