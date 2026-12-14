package events

import (
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// A posture rule takes every posture but pending, which no event has; an
// unknown value is refused.
func TestParsePostures(t *testing.T) {
	for _, p := range types.Postures() {
		got, err := parsePostures([]string{string(p)})
		if p == types.PosturePending {
			if err == nil || !strings.Contains(err.Error(), "never matches") {
				t.Errorf("pending: err %v, want a never-matches error", err)
			}
			continue
		}
		if err != nil || len(got) != 1 || got[0] != p {
			t.Errorf("%s: %v, %v", p, got, err)
		}
	}
	if _, err := parsePostures([]string{"valid"}); err == nil || !strings.Contains(err.Error(), "unknown posture") {
		t.Errorf("unknown posture: err %v", err)
	}
}
