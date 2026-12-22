package peergroup

import (
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
)

// A group with no match that turns a check off does it for every peer.
func TestWarnCatchAllTurnsCheckOff(t *testing.T) {
	for _, tc := range []struct {
		name  string
		group config.PeerGroupConfig
		warn  bool
	}{
		{"rov off", config.PeerGroupConfig{Name: "g", ROV: boolp(false)}, true},
		{"aspa off", config.PeerGroupConfig{Name: "g", ASPA: boolp(false)}, true},
		{"rov on", config.PeerGroupConfig{Name: "g", ROV: boolp(true)}, false},
		{"rov off for one vrf", config.PeerGroupConfig{Name: "g", Match: scope.Config{VRFs: []string{"global"}}, ROV: boolp(false)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(Warnings([]config.PeerGroupConfig{tc.group}), "\n")
			if tc.warn != strings.Contains(got, "applies to every peer") {
				t.Errorf("warnings %q, want one about every peer: %t", got, tc.warn)
			}
		})
	}
}
