package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// The rule condition keys decode under strict loading.
func TestEventConditionKeysFromYAML(t *testing.T) {
	cfg := loadYAML(t, `
vrfs:
  - name: internet-mobile
    rds: ["65000:100"]
peer-groups:
  - name: dia
events:
  rules:
    - name: r
      trigger:
        type: compound
        operator: and
        triggers:
          - { type: prefix, prefixes: ["0.0.0.0/0", "::/0"], match: exact }
          - { type: vrf, vrfs: [global, unnamed, internet-mobile] }
          - { type: peer_group, peer_groups: [dia] }
          - { type: router, routers: ["upe-*", 192.0.2.0/24] }
          - { type: peer, peers: [10.20.0.5] }
          - { type: event, events: [announce, update, withdraw, peer_down] }
          - type: compound
            operator: not
            triggers:
              - { type: prefix, prefix: 10.0.0.0/8 }
`)
	tr := cfg.Events.Rules[0].Trigger.Triggers
	if len(tr) != 7 || len(tr[0].Prefixes) != 2 || tr[0].Match != "exact" || len(tr[1].VRFs) != 3 ||
		tr[2].PeerGroups[0] != "dia" || len(tr[3].Routers) != 2 || tr[4].Peers[0] != "10.20.0.5" ||
		len(tr[5].Events) != 4 || tr[6].Operator != "not" || tr[6].Triggers[0].Prefix != "10.0.0.0/8" {
		t.Errorf("triggers = %+v", tr)
	}
}

// A vrf or peer_group condition naming a VRF or peer group that is not
// configured stops startup, at any depth of compound triggers: a typo must
// not leave a must-fire rule matching nothing (D6).
func TestEventConditionUnknownNames(t *testing.T) {
	const head = "vrfs:\n  - name: internet-mobile\n    rds: [\"65000:100\"]\npeer-groups:\n  - name: dia\nevents:\n  rules:\n"
	for _, tc := range []struct {
		name, rules, want string
	}{
		{"unknown vrf", "    - name: r\n      trigger: { type: vrf, vrfs: [internet] }\n",
			`events.rules[0] (r): trigger: vrf trigger: unknown VRF "internet"`},
		{"unknown peer group", "    - name: r\n      trigger: { type: peer_group, peer_groups: [dia, transit] }\n",
			`events.rules[0] (r): trigger: peer_group trigger: unknown peer group "transit"`},
		{"nested", "    - name: ok\n      trigger: { type: vrf, vrfs: [global] }\n" +
			"    - name: deep\n      trigger:\n        type: compound\n        operator: not\n        triggers:\n" +
			"          - type: compound\n            operator: or\n            triggers:\n" +
			"              - { type: vrf, vrfs: [internet-mobile] }\n              - { type: vrf, vrfs: [Internet-Mobile] }\n",
			`events.rules[1] (deep): trigger: sub-trigger[0]: sub-trigger[1]: vrf trigger: unknown VRF "Internet-Mobile"`},
		{"bad vrf syntax", "    - name: r\n      trigger: { type: vrf, vrfs: [\"65000:100\"] }\n",
			`events.rules[0] (r): trigger: vrf trigger: vrfs: invalid VRF name`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			viper.SetConfigType("yaml")
			if err := viper.ReadConfig(strings.NewReader(head + tc.rules)); err != nil {
				t.Fatal(err)
			}
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load() = %v, want an error containing %q", err, tc.want)
			}
		})
	}
	// global and unnamed are always known; configured names are.
	loadYAML(t, head+"    - name: r\n      trigger: { type: vrf, vrfs: [global, unnamed, internet-mobile] }\n"+
		"    - name: g\n      trigger: { type: peer_group, peer_groups: [dia] }\n")
}

// A key that only some trigger types read stops startup on any other type,
// at any depth; the error names the rule, the trigger type and the key.
func TestTriggerKeysPerType(t *testing.T) {
	const head = "vrfs:\n  - name: internet-mobile\n    rds: [\"65000:100\"]\nevents:\n  rules:\n    - name: r\n      trigger: "
	for _, tc := range []struct {
		name, trigger, want string // want "" loads
	}{
		{"match on vrf", "{ type: vrf, vrfs: [global], match: exact }",
			`events.rules[0] (r): trigger: key "match" does not apply to trigger type vrf (only to prefix)`},
		{"vrfs on prefix", "{ type: prefix, prefix: 0.0.0.0/0, vrfs: [global] }",
			`events.rules[0] (r): trigger: key "vrfs" does not apply to trigger type prefix (only to vrf)`},
		{"prefixes on rib", "{ type: rib, ribs: [loc-rib], prefixes: [0.0.0.0/0] }", `key "prefixes" does not apply to trigger type rib (only to prefix)`},
		{"prefix on event", "{ type: event, events: [withdraw], prefix: 0.0.0.0/0 }", `key "prefix" does not apply to trigger type event (only to prefix)`},
		{"peer_groups on peer", "{ type: peer, peers: [10.0.0.1], peer_groups: [dia] }", `key "peer_groups" does not apply to trigger type peer (only to peer_group)`},
		{"routers on vrf", "{ type: vrf, vrfs: [global], routers: [upe-1] }", `key "routers" does not apply to trigger type vrf (only to router)`},
		{"peers on router", "{ type: router, routers: [upe-1], peers: [10.0.0.1] }", `key "peers" does not apply to trigger type router (only to peer)`},
		{"events on posture", "{ type: posture, postures: [origin-invalid], events: [announce] }", `key "events" does not apply to trigger type posture (only to event)`},
		{"operator on event", "{ type: event, events: [announce], operator: not }", `key "operator" does not apply to trigger type event (only to compound)`},
		{"triggers on vrf", "{ type: vrf, vrfs: [global], triggers: [{ type: cache_unhealthy }] }", `key "triggers" does not apply to trigger type vrf (only to compound)`},
		{"postures on prefix", "{ type: prefix, prefix: 10.0.0.0/8, postures: [origin-invalid] }", `key "postures" does not apply to trigger type prefix (only to posture, posture_change)`},
		{"asns on prefix", "{ type: prefix, prefix: 10.0.0.0/8, asns: [64500] }", `key "asns" does not apply to trigger type prefix (only to asn, protected_asn)`},
		{"asn_match on protected_asn", "{ type: protected_asn, asns: [64500], asn_match: path }", `key "asn_match" does not apply to trigger type protected_asn (only to asn)`},
		{"ribs on posture", "{ type: posture, postures: [secured], ribs: [loc-rib] }", `key "ribs" does not apply to trigger type posture (only to rib)`},
		{"sources on cache_unhealthy", "{ type: cache_unhealthy, sources: [rtr] }", `key "sources" does not apply to trigger type cache_unhealthy (only to source)`},
		{"full_syncs on rtr_stale", "{ type: rtr_stale, full_syncs: false }", `key "full_syncs" does not apply to trigger type rtr_stale (only to rtr_update_impact)`},
		{"min_masked on rtr_bulk_change", "{ type: rtr_bulk_change, min_masked: 3 }", `key "min_masked" does not apply to trigger type rtr_bulk_change (only to rtr_update_impact)`},
		{"nested", "{ type: compound, operator: and, triggers: [{ type: event, events: [peer_down] }, " +
			"{ type: compound, operator: not, triggers: [{ type: vrf, vrfs: [global], match: exact }] }] }",
			`events.rules[0] (r): trigger: sub-trigger[1]: sub-trigger[0]: key "match" does not apply to trigger type vrf (only to prefix)`},
		{"unknown type", "{ type: vrfs, vrfs: [global] }", `events.rules[0] (r): trigger: unknown trigger type "vrfs"`},
		// Each type with its own keys loads.
		{"prefix keys", "{ type: prefix, prefix: 10.0.0.0/8, prefixes: [\"::/0\"], match: exact }", ""},
		{"asn keys", "{ type: asn, asns: [64500], asn_match: path }", ""},
		{"impact keys", "{ type: rtr_update_impact, min_coverage_lost: 1, min_newly_invalid: 1, min_routes_changed: 1, min_masked: 1, full_syncs: false }", ""},
		{"scope keys", "{ type: compound, operator: or, triggers: [{ type: vrf, vrfs: [internet-mobile] }, { type: router, routers: [upe-1] }, " +
			"{ type: peer, peers: [10.0.0.1] }, { type: event, events: [peer_down] }, { type: source, sources: [bmp] }, { type: rib, ribs: [loc-rib] }, " +
			"{ type: posture_change, postures: [origin-invalid] }, { type: protected_asn, asns: [1] }, { type: cache_unhealthy }, " +
			"{ type: rtr_bulk_change }, { type: rtr_stale }, { type: rtr_data_regressed }] }", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			viper.SetConfigType("yaml")
			if err := viper.ReadConfig(strings.NewReader(head + tc.trigger + "\n")); err != nil {
				t.Fatal(err)
			}
			_, err := Load()
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("Load() = %v, want it to load", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("Load() = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

// Every TriggerConfig key belongs to some trigger type: a key added to
// TriggerConfig without a type to read it would be refused everywhere.
func TestTriggerKeysCoverEveryField(t *testing.T) {
	typ := reflect.TypeOf(TriggerConfig{})
	for i := 0; i < typ.NumField(); i++ {
		key := fieldKey(typ.Field(i))
		if key == "type" {
			continue
		}
		found := false
		for _, keys := range triggerKeys {
			found = found || slices.Contains(keys, key)
		}
		if !found {
			t.Errorf("TriggerConfig key %q is read by no trigger type in triggerKeys", key)
		}
	}
}
