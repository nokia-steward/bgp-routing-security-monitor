package server

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// validation.rov false, through raven serve's own wiring: ingest gives ROV
// NotEvaluated and still runs ASPA, an RTR update (full or incremental)
// gives no route an ROV state, and the API shows no VRP trace. RTR
// revalidation used to run ROV whatever validation.rov said, so routes took
// ROV states after the first RTR update.
func TestROVOffRTRUpdateAssignsNoROVState(t *testing.T) {
	s, err := New(&config.Config{Validation: config.ValidationConfig{ROV: false, ASPA: true}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.engine.SetASPAEnabled(true)
	s.engine.SetASPAData(true) // as after an RTR version 2 sync
	peer := netip.MustParseAddr("192.0.2.1")
	s.aspaStore.AddProvider(2, 64999) // route 1, path [64501 2], is a leak from upstream AS64501
	for i := 0; i < 4; i++ {
		s.ingestRoute(*benchRoute(peer, i, 1), 1, uint64(i+1))
	}
	for i := 0; i < 4; i++ {
		if got := lookup2(s, peer, i).ROV.State; got != types.ROVNotEvaluated {
			t.Fatalf("ingested route %d ROV = %s, want NotEvaluated", i, got)
		}
	}
	if got := lookup2(s, peer, 1); got.ASPA.State != types.ASPAInvalid || got.SecurityPosture != types.PosturePathSuspect {
		t.Fatalf("leak route ASPA %s posture %s, want Invalid path-suspect", got.ASPA.State, got.SecurityPosture)
	}

	// An incremental update with VRPs for routes 0 and 3 (Valid, Invalid
	// with ROV on), then a full one.
	v0 := types.VRP{Prefix: benchRoute(peer, 0, 1).Prefix, ASN: 1, MaxLength: 24}
	v3 := types.VRP{Prefix: benchRoute(peer, 3, 1).Prefix, ASN: 64999, MaxLength: 24}
	s.vrpStore.AddVRP(v0)
	s.vrpStore.AddVRP(v3)
	s.vrpStore.RebuildIndex()
	s.RequestRevalidationDelta(&store.Delta{VRPAnnounced: []types.VRP{v0, v3}})
	revalidateNow(t, s)
	s.RequestRevalidation()
	revalidateNow(t, s)

	for i := 0; i < 4; i++ {
		if got := lookup2(s, peer, i).ROV.State; got != types.ROVNotEvaluated {
			t.Errorf("after RTR updates, route %d ROV = %s, want NotEvaluated", i, got)
		}
	}
	for _, rr := range apiRoutes(t, s) {
		if rr.ROVVRPs != nil || rr.ROVDecidingVRP != nil {
			t.Errorf("API route %s has a VRP trace with ROV off", rr.Prefix)
		}
		if rr.ROV != "NotEvaluated" && rr.Prefix != "" {
			t.Errorf("API route %s rov = %q, want NotEvaluated", rr.Prefix, rr.ROV)
		}
	}
}
