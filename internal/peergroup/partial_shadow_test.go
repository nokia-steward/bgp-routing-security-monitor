package peergroup

import (
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
)

// A setting that an earlier, wider group always overrides with another
// value gets a warning, also when the group supplies another setting.
func TestWarnPartlyShadowedSetting(t *testing.T) {
	global := scope.Config{VRFs: []string{"global"}}
	transit := scope.Config{VRFs: []string{"global"}, Peers: []string{"192.0.2.1"}}
	for _, tc := range []struct {
		name   string
		groups []config.PeerGroupConfig
		warn   bool
	}{
		{"other value", []config.PeerGroupConfig{
			{Name: "global-customers", Match: global, NeighborRole: "customer"},
			{Name: "transit", Match: transit, NeighborRole: "provider", ROV: boolp(true)}}, true},
		{"same value", []config.PeerGroupConfig{
			{Name: "global-customers", Match: global, NeighborRole: "customer"},
			{Name: "transit", Match: transit, NeighborRole: "customer", ROV: boolp(true)}}, false},
		{"specific group first", []config.PeerGroupConfig{
			{Name: "transit", Match: transit, NeighborRole: "provider", ROV: boolp(true)},
			{Name: "global-customers", Match: global, NeighborRole: "customer"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(Warnings(tc.groups), "\n")
			t.Logf("warnings: %q", got)
			if tc.warn != strings.Contains(got, "neighbor-role") {
				t.Errorf("warning about neighbor-role: want %t, got %q", tc.warn, got)
			}
		})
	}
}
