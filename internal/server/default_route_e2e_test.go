package server

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/bmp/bmptest"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/events"
)

// docsDefaultRouteRules reads the default-route rules example from the
// Active Response guide, the YAML block under "### Default-route rules", and
// loads it with config.Load, strict and validated as raven serve does: the
// documented rules are the ones tested.
func docsDefaultRouteRules(t *testing.T) *config.Config {
	t.Helper()
	doc, err := os.ReadFile("../../docs/user-guide/active-response.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(doc), "### Default-route rules")
	if !ok {
		t.Fatal(`no "### Default-route rules" section in active-response.md`)
	}
	_, rest, ok = strings.Cut(rest, "```yaml\n")
	block, _, ok2 := strings.Cut(rest, "```")
	if !ok || !ok2 {
		t.Fatal("no YAML block in the default-route rules section")
	}
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(strings.NewReader(block)); err != nil {
		t.Fatalf("the documented rules do not parse: %v", err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("the documented rules do not load: %v", err)
	}
	return cfg
}

// The design's three default-route rules, as documented, end to end: a
// fake router's BMP announcements, withdrawals, Peer Down and session end
// through raven serve's ingest, the event engine and webhook delivery.
// Each rule fires exactly for its own case: a default in the global table,
// the VRF's default withdrawn, a VRF session down (by Peer Down and by the
// BMP session's end) and nothing else.
func TestE2EDefaultRouteRules(t *testing.T) {
	// Not parallel: config.Load reads viper's global state.
	doc := docsDefaultRouteRules(t)
	var names []string
	rules := doc.Events.Rules
	for i, r := range rules {
		names = append(names, r.Name)
		for j := range r.Actions {
			rules[i].Actions[j].URL = "hook:" + r.Name
		}
	}
	if strings.Join(names, ",") != "default-in-global-table,default-withdrawn-from-vrf,vrf-session-down" {
		t.Fatalf("documented rules %v", names)
	}
	h := startE2E(t, e2eConfig{rules: rules, vrfs: doc.VRFs})
	h.ready()

	const rd = 0x0000_fde8_00000064 // 65000:100, internet-mobile
	vrfPeer := bmptest.Peer{Addr: netip.MustParseAddr("10.20.0.5"), ASN: 64530, BGPID: netip.MustParseAddr("10.20.0.5"),
		Type: 1, Distinguisher: rd}
	vrfPeer2 := bmptest.Peer{Addr: netip.MustParseAddr("10.20.0.6"), ASN: 64531, BGPID: netip.MustParseAddr("10.20.0.6"),
		Type: 1, Distinguisher: rd}
	def4, def6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	more := netip.MustParsePrefix("192.0.2.0/24")
	cgn := netip.MustParsePrefix("100.64.0.0/22")
	inTable := func(p bmptest.Peer, pfx netip.Prefix) func() bool {
		return func() bool {
			for _, r := range h.s.table.GetByPrefix(pfx) {
				if r.PeerAddr == p.Addr && r.PeerDistinguisher == p.Distinguisher {
					return true
				}
			}
			return false
		}
	}
	posts := func(rule string) []webhookPost {
		return h.hooks.matching(func(p webhookPost) bool { return p.Rule == rule })
	}

	// A default in the global table: fires default-in-global-table, once
	// per family; a more specific route does not (match: exact).
	h.announce(bmptest.Route{Prefix: more, ASPath: []uint32{64501, 64496}},
		bmptest.Route{Prefix: def4, ASPath: []uint32{64501}}, bmptest.Route{Prefix: def6, ASPath: []uint32{64501}})
	got := h.hooks.await(t, 2, "default-in-global-table", func(p webhookPost) bool { return p.Rule == "default-in-global-table" })
	for _, p := range got {
		if p.Body["vrf"] != "global" || p.Body["type"] != "new_route" || (p.Body["prefix"] != "0.0.0.0/0" && p.Body["prefix"] != "::/0") {
			t.Errorf("default-in-global-table fired for %v", p.Body)
		}
	}

	// The VRF's default, announced: no rule. Withdrawn: fires
	// default-withdrawn-from-vrf.
	h.feed.PeerUp(vrfPeer)
	h.feed.Announce(vrfPeer, bmptest.Route{Prefix: def4, ASPath: []uint32{64530}}, bmptest.Route{Prefix: cgn, ASPath: []uint32{64530}})
	waitUntil(t, "the VRF's routes in the table", func() bool { return inTable(vrfPeer, def4)() && inTable(vrfPeer, cgn)() })
	h.feed.Withdraw(vrfPeer, def4)
	got = h.hooks.await(t, 1, "default-withdrawn-from-vrf", func(p webhookPost) bool { return p.Rule == "default-withdrawn-from-vrf" })
	if b := got[0].Body; b["vrf"] != "internet-mobile" || b["prefix"] != "0.0.0.0/0" || b["type"] != "route_withdraw" ||
		b["peer_distinguisher"] != "65000:100" {
		t.Errorf("default-withdrawn-from-vrf fired for %v", b)
	}
	// Withdrawing a global route or a VRF route that is not a default
	// fires nothing.
	h.feed.Withdraw(h.peer, more)
	h.feed.Withdraw(vrfPeer, cgn)
	waitUntil(t, "the withdrawals applied", func() bool { return !inTable(h.peer, more)() && !inTable(vrfPeer, cgn)() })
	h.feed.Announce(vrfPeer, bmptest.Route{Prefix: cgn, ASPath: []uint32{64530}})
	waitUntil(t, "the VRF route back", inTable(vrfPeer, cgn))

	// A VRF session's Peer Down: fires vrf-session-down, once, with the
	// instance and the routes it removed.
	h.feed.PeerDown(vrfPeer)
	got = h.hooks.await(t, 1, "vrf-session-down", func(p webhookPost) bool { return p.Rule == "vrf-session-down" })
	wantDown := func(b map[string]any, peer string, asn float64, cause string, routes float64) {
		t.Helper()
		for k, want := range map[string]any{"type": "peer_down", "vrf": "internet-mobile", "peer_addr": peer, "peer_asn": asn,
			"peer_distinguisher": "65000:100", "peer_type": "rd", "router_name": "e2e-router", "prefix": "", "source": "bmp"} {
			if b[k] != want {
				t.Errorf("%s peer_down %s = %#v, want %#v", peer, k, b[k], want)
			}
		}
		pd, _ := b["peer_down"].(map[string]any)
		if pd["cause"] != cause || pd["routes_removed"] != routes {
			t.Errorf("%s peer_down = %v, want cause %s, %v routes", peer, pd, cause, routes)
		}
	}
	wantDown(got[0].Body, "10.20.0.5", 64530, "peer_down", 1)

	// The BMP session ends with a second VRF peer up: vrf-session-down for
	// it, from the session end, with the sysName the router had. The
	// global peer's peer_down is emitted, and no rule sends it.
	h.feed.PeerUp(vrfPeer2)
	h.feed.Announce(vrfPeer2, bmptest.Route{Prefix: def4, ASPath: []uint32{64531}}, bmptest.Route{Prefix: cgn, ASPath: []uint32{64531}})
	waitUntil(t, "the second VRF peer's routes", func() bool { return inTable(vrfPeer2, def4)() && inTable(vrfPeer2, cgn)() })
	h.feed.Close()
	got = h.hooks.await(t, 2, "vrf-session-down", func(p webhookPost) bool { return p.Rule == "vrf-session-down" })
	wantDown(got[1].Body, "10.20.0.6", 64531, "session_end", 2)
	waitUntil(t, "the global peer's peer_down", func() bool { return len(h.emittedOfType(events.EventTypePeerDown)) == 3 })
	h.waitTable(0, "the session end's removals")
	h.stop()

	// Exactly these, and nothing else.
	if n := len(posts("default-in-global-table")); n != 2 {
		t.Errorf("default-in-global-table fired %d times, want 2", n)
	}
	if n := len(posts("default-withdrawn-from-vrf")); n != 1 {
		t.Errorf("default-withdrawn-from-vrf fired %d times, want 1", n)
	}
	if n := len(posts("vrf-session-down")); n != 2 {
		t.Errorf("vrf-session-down fired %d times, want 2", n)
	}
	var global *events.Event
	for _, ev := range h.emittedOfType(events.EventTypePeerDown) {
		if ev.PeerDown.Peer == h.peer.Addr {
			global = &ev
		}
	}
	if global == nil || global.VRF != "global" || global.PeerDown.Cause != events.PeerDownCauseSessionEnd || global.PeerDown.Routes != 2 {
		t.Errorf("global peer's peer_down = %+v, want a session end in global with 2 routes", global)
	}
}
