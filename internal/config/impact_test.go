package config

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// rtr.impact defaults and values, and the rtr_update_impact trigger's keys,
// which the strict check knows.
func TestRTRImpactConfig(t *testing.T) {
	cfg := loadYAML(t, "rtr:\n  caches: []\n")
	if im := cfg.RTR.Impact; im.History != 256 || im.Items != 50 || im.Top != 10 {
		t.Errorf("defaults = %+v, want 256, 50, 10", im)
	}
	doc := `rtr:
  impact:
    history: 32
    items: 5
    top: 3
events:
  rules:
    - name: impact
      trigger:
        type: rtr_update_impact
        min_coverage_lost: 1
        min_newly_invalid: 0
        min_routes_changed: 100
        min_masked: 2
        full_syncs: false
      actions:
        - type: log
`
	keys, err := UnknownKeysYAML([]byte(doc))
	if err != nil || len(keys) != 0 {
		t.Fatalf("unknown keys %+v (%v)", keys, err)
	}
	cfg = loadYAML(t, doc)
	tc := cfg.Events.Rules[0].Trigger
	if im := cfg.RTR.Impact; im.History != 32 || im.Items != 5 || im.Top != 3 {
		t.Errorf("rtr.impact = %+v", im)
	}
	if *tc.MinCoverageLost != 1 || *tc.MinNewlyInvalid != 0 || *tc.MinRoutesChanged != 100 || *tc.MinMasked != 2 || *tc.FullSyncs {
		t.Errorf("trigger = %+v", tc)
	}
	unset := loadYAML(t, "events:\n  rules:\n    - {name: x, trigger: {type: rtr_update_impact}}\n").Events.Rules[0].Trigger
	if unset.MinCoverageLost != nil || unset.FullSyncs != nil {
		t.Errorf("unset thresholds read as %+v, want nil (the trigger's defaults apply)", unset)
	}
	for _, bad := range []string{"history: 0", "items: 0", "top: 0"} {
		viper.Reset()
		viper.SetConfigType("yaml")
		if err := viper.ReadConfig(strings.NewReader("rtr:\n  impact:\n    " + bad + "\n")); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "rtr.impact") {
			t.Errorf("rtr.impact.%s: %v, want an error", bad, err)
		}
	}
	viper.Reset()
}
