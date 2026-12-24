package validation

import (
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Leading confederation segments are removed when the route leaves the
// confederation (RFC 5065 §4.1), so they do not hide a private origin.
func TestPrivateOriginBehindConfederation(t *testing.T) {
	confed := types.ASSegment{Type: types.ASSegmentConfedSequence, ASNs: []uint32{65010}}
	for _, tc := range []struct {
		name                string
		route               *types.Route
		nearest, allPrivate uint32
	}{
		{"whole path private", poRoute(confed, seq(65001)), 64500, 64500},
		{"public before private", poRoute(confed, seq(64496, 65001)), 64496, 65001},
	} {
		if got := validatedAs(tc.route, config.PrivateOriginNearestPublic); got != tc.nearest {
			t.Errorf("%s, nearest-public: validated as AS%d, want AS%d", tc.name, got, tc.nearest)
		}
		if got := validatedAs(tc.route, config.PrivateOriginAllPrivate); got != tc.allPrivate {
			t.Errorf("%s, all-private: validated as AS%d, want AS%d", tc.name, got, tc.allPrivate)
		}
	}
}
