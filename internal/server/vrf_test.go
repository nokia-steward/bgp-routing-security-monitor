package server

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/events"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// newVRFServer is newTestServer with one VRF configured: internet-mobile,
// RD 65000:100.
func newVRFServer(t *testing.T) *Server {
	t.Helper()
	s, err := New(&config.Config{Validation: config.ValidationConfig{ROV: true},
		VRFs: []config.VRFConfig{{Name: "internet-mobile", RDs: []string{"65000:100"}}}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func vrfTestRoute(rd uint64, prefix string) types.Route {
	return types.Route{Router: routerA, PeerDistinguisher: rd, PeerAddr: netip.MustParseAddr("10.20.0.5"), PeerASN: 64530,
		Prefix: netip.MustParsePrefix(prefix), ASPath: []uint32{64530}, RIBType: types.AdjRIBInPre}
}

// raven_routes_total and raven_route_table_size count per vrf label: each
// configured VRF, global, and unnamed for every RD no VRF names, all of
// them together; the configured VRF's series exist at 0 from the start.
func TestRouteMetricsVRFLabel(t *testing.T) {
	s := newVRFServer(t)
	if !gaugeExists(t, "raven_routes_total", map[string]string{"posture": "secured", "afi": "ipv6", "rib": "loc-rib", "vrf": "internet-mobile"}) {
		t.Error("configured VRF's series not created at 0")
	}
	const mob, rd300, rd400 = 0x0000_fde8_00000064, 0x0000_fde8_0000012c, 0x0000_fde8_00000190
	for i, r := range []types.Route{
		vrfTestRoute(0, "0.0.0.0/0"),
		vrfTestRoute(mob, "0.0.0.0/0"), vrfTestRoute(mob, "100.64.0.0/22"),
		vrfTestRoute(rd300, "0.0.0.0/0"), vrfTestRoute(rd400, "0.0.0.0/0"), vrfTestRoute(rd400, "100.64.4.0/22"),
	} {
		s.ingestRoute(r, 1, uint64(i+1))
	}
	s.updateRouteMetrics()
	for v, want := range map[string]float64{"global": 1, "internet-mobile": 2, "unnamed": 3} {
		if got := gaugeValue(t, "raven_route_table_size", map[string]string{"rib": "adj-rib-in-pre", "vrf": v}); got != want {
			t.Errorf("raven_route_table_size{vrf=%q} = %v, want %v", v, got, want)
		}
		var sum float64
		for _, p := range []string{"secured", "origin-only", "path-suspect", "path-only", "unverified", "origin-invalid"} {
			sum += gaugeValue(t, "raven_routes_total", map[string]string{"posture": p, "afi": "ipv4", "rib": "adj-rib-in-pre", "vrf": v})
		}
		if sum != want {
			t.Errorf("raven_routes_total{vrf=%q} sums to %v, want %v", v, sum, want)
		}
	}
	// No series carries a raw RD.
	for _, rd := range []string{"65000:300", "65000:400"} {
		if gaugeExists(t, "raven_route_table_size", map[string]string{"rib": "adj-rib-in-pre", "vrf": rd}) {
			t.Errorf("a series has vrf=%q", rd)
		}
	}
}

// Route events carry the route's VRF name, "" for an unnamed RD.
func TestEventsCarryVRF(t *testing.T) {
	s := newVRFServer(t)
	s.eventEngine = events.NewEngine(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var got []string
	s.testEmitted = func(ev events.Event) { got = append(got, ev.VRF) }
	s.ingestRoute(vrfTestRoute(0, "0.0.0.0/0"), 1, 1)
	s.ingestRoute(vrfTestRoute(0x0000_fde8_00000064, "0.0.0.0/0"), 1, 2)
	s.ingestRoute(vrfTestRoute(0x0000_fde8_0000012c, "0.0.0.0/0"), 1, 3)
	r := vrfTestRoute(0x0000_fde8_00000064, "0.0.0.0/0")
	s.ingestWithdrawal(types.Withdrawal{Router: r.Router, PeerDistinguisher: r.PeerDistinguisher, PeerAddr: r.PeerAddr,
		Prefix: r.Prefix, RIBType: r.RIBType}, 1)
	want := []string{"global", "internet-mobile", "", "internet-mobile"}
	if len(got) != len(want) {
		t.Fatalf("event VRFs %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("event %d VRF %q, want %q", i, got[i], want[i])
		}
	}
}
