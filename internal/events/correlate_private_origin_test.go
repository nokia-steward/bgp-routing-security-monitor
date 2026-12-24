package events

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/external"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// The world never sees a private origin: a route is compared as the AS ROV
// validated it as.
func TestGlobalCorrelateUsesValidatedOrigin(t *testing.T) {
	for _, tc := range []struct {
		name      string
		validated uint32
		want      external.GlobalConsensus
	}{
		{"substituted", 64500, external.ConsensusMatch},
		{"not substituted", 0, external.ConsensusDivergent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakeGlobalProvider{summary: external.GlobalOriginSummary{
				Origins: []external.GlobalOriginObservation{{ASN: 64500, CollectorCount: 300}}, CollectorCount: 300}}
			ev := Event{Route: &types.Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASPath: []uint32{65001},
				ROV: types.ROVResult{ValidatedOrigin: tc.validated}}}
			newGlobalCorrelateAction(p, 0, slog.Default()).Enrich(context.Background(), &ev)
			if ev.GlobalVisibility.Consensus != tc.want {
				t.Errorf("local origin AS%d, consensus %s, want %s", ev.GlobalVisibility.LocalOrigin, ev.GlobalVisibility.Consensus, tc.want)
			}
		})
	}
}
