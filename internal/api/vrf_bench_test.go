package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/vrf"
)

// vrfBenchTable is a synthetic million-route table, built once: on two
// routers, 600k global-instance Adj-RIB-In routes (from 6 peers), 200k
// Loc-RIB routes of a named VRF (RD 65000:100) and 200k of an RD no VRF
// names (65000:300).
var vrfBenchTable = sync.OnceValues(func() (*routetable.Table, *vrf.Resolver) {
	t := routetable.New()
	routers := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	const named, unnamed = 0x0000_fde8_00000064, 0x0000_fde8_0000012c
	add := func(i int, rd uint64, rib types.RIBType, peer netip.Addr) {
		a := netip.AddrFrom4([4]byte{byte(10 + i>>16), byte(i >> 8), byte(i), 0})
		t.Insert(&types.Route{Router: routers[i%2], PeerDistinguisher: rd, PeerAddr: peer, PeerASN: 64500,
			Prefix: netip.PrefixFrom(a, 24), ASPath: []uint32{64500, uint32(65000 + i%500)}, RIBType: rib})
	}
	for i := range 600_000 {
		add(i, 0, types.AdjRIBInPre, netip.AddrFrom4([4]byte{198, 51, 100, byte(1 + i%6)}))
	}
	for i := range 200_000 {
		add(i, named, types.LocRIB, netip.IPv4Unspecified())
		add(i, unnamed, types.LocRIB, netip.IPv4Unspecified())
	}
	defs, err := vrf.Compile([]config.VRFConfig{{Name: "internet-mobile", RDs: []string{"65000:100"}}})
	if err != nil {
		panic(err)
	}
	return t, vrf.NewResolver(defs, nil)
})

// BenchmarkVRFFilterSelect is the route selection of raven routes --vrf V
// with no prefix: a full scan of the default view, each route's VRF looked
// up.
func BenchmarkVRFFilterSelect(b *testing.B) {
	table, res := vrfBenchTable()
	for _, v := range []string{"global", "internet-mobile", "unnamed"} {
		b.Run(v, func(b *testing.B) {
			f, err := parseRouteFilter(url.Values{"vrf": {v}}, filterEnv{vrfs: res})
			if err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			for b.Loop() {
				if n := len(f.routes(table)); n == 0 {
					b.Fatal("no routes")
				}
			}
		})
	}
	b.Run("no-filter", func(b *testing.B) {
		f, _ := parseRouteFilter(url.Values{}, filterEnv{vrfs: res})
		for b.Loop() {
			f.routes(table)
		}
	})
}

// BenchmarkVRFFilterHTTP is the whole /api/v1/routes?vrf=global answer:
// selection and JSON encoding of every matching route.
func BenchmarkVRFFilterHTTP(b *testing.B) {
	table, res := vrfBenchTable()
	s := NewServer(table, nil, store.NewVRPStore(), slog.New(slog.NewTextHandler(io.Discard, nil)), "bench")
	s.SetVRFResolver(res)
	// rib=adj-rib-in-pre selects the same 600k routes as vrf=global with no
	// VRF lookup: the encoding baseline.
	for _, q := range []string{"vrf=global", "rib=adj-rib-in-pre", "vrf=internet-mobile"} {
		b.Run(q, func(b *testing.B) {
			for b.Loop() {
				rec := httptest.NewRecorder()
				rec.Body = nil // discard: only the time to answer counts
				s.handleRoutes(discardWriter{rec}, httptest.NewRequest(http.MethodGet, "/api/v1/routes?"+q, nil))
			}
		})
	}
}

// discardWriter is an http.ResponseWriter that drops the body.
type discardWriter struct{ *httptest.ResponseRecorder }

func (d discardWriter) Write(p []byte) (int, error) { return len(p), nil }
