package cli

import (
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Every posture has its RIB state: a route RPKI did not check (ROV off, or
// not validated yet) is UNCHECKED, neither clean nor suspicious; none falls
// to the default "posture=..." branch, which is for values the CLI does not
// know.
func TestClassifyRIB(t *testing.T) {
	want := map[types.SecurityPosture]string{
		types.PostureSecured:       ribClean,
		types.PostureOriginOnly:    ribClean,
		types.PosturePathOnly:      ribClean,
		types.PostureUnverified:    ribClean,
		types.PostureNotEvaluated:  ribUnchecked,
		types.PosturePending:       ribUnchecked,
		types.PosturePathSuspect:   ribSuspicious,
		types.PostureOriginInvalid: ribSuspicious,
	}
	for _, p := range types.Postures() {
		w, ok := want[p]
		if !ok {
			t.Errorf("%s: no expected RIB state; add it here and to classifyRIB", p)
			continue
		}
		state, reason := classifyRIB(stealthyRoute{Posture: string(p), ROV: "Valid"})
		if state != w {
			t.Errorf("%s: state %s, want %s", p, state, w)
		}
		if strings.HasPrefix(reason, "posture=") {
			t.Errorf("%s: fell to the default branch (%q)", p, reason)
		}
	}
	// A daemon from before pending sends an empty posture for a route not
	// validated yet; an unknown value is suspicious.
	if state, _ := classifyRIB(stealthyRoute{}); state != ribUnchecked {
		t.Errorf("empty posture: %s, want UNCHECKED", state)
	}
	if state, reason := classifyRIB(stealthyRoute{Posture: "bogus"}); state != ribSuspicious || reason != "posture=bogus" {
		t.Errorf("unknown posture: %s %q", state, reason)
	}
}
