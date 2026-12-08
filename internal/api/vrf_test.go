package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/audit"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/explain"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/impact"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/aspa"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/vrf"
)

const (
	rdMobile  = 0x0000_fde8_00000064 // 65000:100, named internet-mobile
	rdUnnamed = 0x0000_fde8_0000012c // 65000:300, named by nothing
)

var (
	vrfRouter = netip.MustParseAddr("192.0.2.1")
	vrfPeer   = netip.MustParseAddr("80.81.194.180")
)

// vrfServer serves a table with the same CE address on one router in the
// global table and in a named VRF, that VRF's Loc-RIB, and a peer in an RD
// no VRF names: four instances, one route each, all for 0.0.0.0/0.
func vrfServer(t *testing.T) (*Server, *routetable.Table, *vrf.Resolver) {
	t.Helper()
	table := routetable.New()
	dflt := netip.MustParsePrefix("0.0.0.0/0")
	for _, r := range []*types.Route{
		{PeerDistinguisher: 0, PeerType: types.PeerTypeGlobal, PeerAddr: vrfPeer, RIBType: types.AdjRIBInPre},
		{PeerDistinguisher: rdMobile, PeerType: types.PeerTypeRD, PeerAddr: vrfPeer, RIBType: types.AdjRIBInPre},
		{PeerDistinguisher: rdMobile, PeerType: types.PeerTypeLocRIB, PeerAddr: netip.IPv4Unspecified(), RIBType: types.LocRIB},
		{PeerDistinguisher: rdUnnamed, PeerType: types.PeerTypeRD, PeerAddr: vrfPeer, RIBType: types.AdjRIBInPre},
	} {
		r.Router, r.Prefix, r.PeerASN, r.ASPath = vrfRouter, dflt, 64530, []uint32{64530}
		table.Insert(r)
	}
	defs, err := vrf.Compile([]config.VRFConfig{{Name: "internet-mobile", RDs: []string{"65000:100"}}})
	if err != nil {
		t.Fatal(err)
	}
	res := vrf.NewResolver(defs, nil)
	s := NewServer(table, nil, store.NewVRPStore(), slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	s.SetVRFResolver(res)
	s.routers = fakeRouters{vrfRouter: "upe-1"}
	return s, table, res
}

// key is a route's instance as the API reports it.
func key(r RouteResponse) string { return r.VRF + "|" + r.PeerDistinguisher + "|" + r.RIB }

// vrf and rd filter /api/v1/routes; every route carries vrf; nothing is
// dropped or merged: the same address in two instances is two routes.
func TestRoutesVRFFilter(t *testing.T) {
	s, _, _ := vrfServer(t)
	for _, tc := range []struct {
		q    url.Values
		want []string
	}{
		{url.Values{}, []string{"global||adj-rib-in-pre", "internet-mobile|65000:100|adj-rib-in-pre",
			"internet-mobile|65000:100|loc-rib", "|65000:300|adj-rib-in-pre"}},
		{url.Values{"vrf": {"global"}}, []string{"global||adj-rib-in-pre"}},
		{url.Values{"vrf": {"internet-mobile"}}, []string{"internet-mobile|65000:100|adj-rib-in-pre", "internet-mobile|65000:100|loc-rib"}},
		{url.Values{"vrf": {"unnamed"}}, []string{"|65000:300|adj-rib-in-pre"}},
		{url.Values{"vrf": {"global,unnamed"}}, []string{"global||adj-rib-in-pre", "|65000:300|adj-rib-in-pre"}},
		{url.Values{"vrf": {"global", "unnamed"}}, []string{"global||adj-rib-in-pre", "|65000:300|adj-rib-in-pre"}},
		{url.Values{"rd": {"65000:300"}}, []string{"|65000:300|adj-rib-in-pre"}},
		{url.Values{"rd": {"65000:*"}}, []string{"internet-mobile|65000:100|adj-rib-in-pre", "internet-mobile|65000:100|loc-rib",
			"|65000:300|adj-rib-in-pre"}},
		{url.Values{"vrf": {"internet-mobile"}, "rib": {"loc-rib"}}, []string{"internet-mobile|65000:100|loc-rib"}},
		{url.Values{"vrf": {"global"}, "prefix": {"0.0.0.0/0"}}, []string{"global||adj-rib-in-pre"}},
		{url.Values{"vrf": {"internet-mobile"}, "peer": {vrfPeer.String()}}, []string{"internet-mobile|65000:100|adj-rib-in-pre"}},
		{url.Values{"vrf": {"global"}, "router": {"upe-*"}}, []string{"global||adj-rib-in-pre"}},
		{url.Values{"vrf": {"global"}, "router": {"pe-*"}}, nil},
		{url.Values{"router": {"192.0.2.0/24"}, "rd": {"65000:100"}}, []string{"internet-mobile|65000:100|adj-rib-in-pre",
			"internet-mobile|65000:100|loc-rib"}},
	} {
		code, rs := getRoutes(t, s, tc.q)
		if code != http.StatusOK {
			t.Errorf("%v: status %d", tc.q, code)
			continue
		}
		var got []string
		for _, r := range rs {
			got = append(got, key(r))
		}
		slices.Sort(got)
		want := slices.Clone(tc.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%v: %v, want %v", tc.q, got, want)
		}
	}
	for _, q := range []url.Values{{"vrf": {"internet-mobil"}}, {"rd": {"6500*:1"}}, {"rd": {"0:0"}}, {"vrf": {"a:b"}}} {
		rec := httptest.NewRecorder()
		s.handleRoutes(rec, httptest.NewRequest(http.MethodGet, "/api/v1/routes?"+q.Encode(), nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%v: status %d, want 400", q, rec.Code)
		}
		if q.Get("vrf") == "internet-mobil" && !strings.Contains(rec.Body.String(), "internet-mobile, global, unnamed") {
			t.Errorf("unknown VRF error does not list the known ones: %s", rec.Body.String())
		}
	}
	// vrf is in the JSON even when empty (unnamed), so consumers can rely on it.
	rec := httptest.NewRecorder()
	s.handleRoutes(rec, httptest.NewRequest(http.MethodGet, "/api/v1/routes?rd=65000:300", nil))
	if !strings.Contains(rec.Body.String(), `"vrf": ""`) || !strings.Contains(rec.Body.String(), `"peer_distinguisher": "65000:300"`) {
		t.Errorf("unnamed route JSON: %s", rec.Body.String())
	}
}

// watch takes the same vrf filter and its events carry vrf.
func TestWatchVRFFilter(t *testing.T) {
	s, table, _ := vrfServer(t)
	f, err := parseRouteFilter(url.Values{"vrf": {"internet-mobile"}}, s.filterEnv())
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan RouteResponse, 8)
	s.watchSubs[ch] = &watcher{filter: f}
	for _, r := range table.AllIn(types.DefaultView) {
		s.NotifyRoute(r)
	}
	close(ch)
	var got []string
	for rr := range ch {
		got = append(got, key(rr))
	}
	slices.Sort(got)
	if want := []string{"internet-mobile|65000:100|adj-rib-in-pre", "internet-mobile|65000:100|loc-rib"}; !slices.Equal(got, want) {
		t.Errorf("watch events %v, want %v", got, want)
	}
}

// peers and status take vrf and rd, peers carry vrf, and status counts the
// default view per VRF, every label present.
func TestPeersAndStatusVRF(t *testing.T) {
	s, _, _ := vrfServer(t)
	s.bmpPeers = fakePeers{
		{Router: vrfRouter, Addr: vrfPeer, State: "up"},
		{Router: vrfRouter, Distinguisher: rdMobile, PeerType: types.PeerTypeRD, Addr: vrfPeer, State: "up"},
		{Router: vrfRouter, Distinguisher: rdMobile, PeerType: types.PeerTypeLocRIB, Addr: netip.IPv4Unspecified(), State: "up"},
		{Router: vrfRouter, Distinguisher: rdUnnamed, PeerType: types.PeerTypeRD, Addr: vrfPeer, State: "up"},
	}
	peers := func(q string) []PeerResponse {
		rec := httptest.NewRecorder()
		s.handlePeers(rec, httptest.NewRequest(http.MethodGet, "/api/v1/peers?"+q, nil))
		var out []PeerResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v: %s", q, err, rec.Body.String())
		}
		return out
	}
	all := peers("")
	var vrfs []string
	for _, p := range all {
		vrfs = append(vrfs, p.VRF+"|"+p.PeerDistinguisher)
	}
	slices.Sort(vrfs)
	if want := []string{"global|", "internet-mobile|65000:100", "internet-mobile|65000:100", "|65000:300"}; !slices.Equal(vrfs, want) {
		t.Errorf("peer VRFs %v, want %v", vrfs, want)
	}
	if n := len(peers("vrf=internet-mobile")); n != 2 {
		t.Errorf("vrf=internet-mobile: %d peers, want 2", n)
	}
	if n := len(peers("vrf=unnamed")); n != 1 {
		t.Errorf("vrf=unnamed: %d peers, want 1", n)
	}
	if n := len(peers("router=upe-1&vrf=global")); n != 1 {
		t.Errorf("router=upe-1&vrf=global: %d peers, want 1", n)
	}
	rec := httptest.NewRecorder()
	s.handlePeers(rec, httptest.NewRequest(http.MethodGet, "/api/v1/peers?vrf=nope", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown VRF: status %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	var st StatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	want := map[string]uint64{"internet-mobile": 2, "global": 1, "unnamed": 1}
	if len(st.RouteTable.ByVRF) != len(want) {
		t.Errorf("by_vrf %v, want %v", st.RouteTable.ByVRF, want)
	}
	for k, v := range want {
		if st.RouteTable.ByVRF[k] != v {
			t.Errorf("by_vrf[%s] = %d, want %d", k, st.RouteTable.ByVRF[k], v)
		}
	}
}

// explain takes vrf and rd and names each route's VRF.
func TestExplainVRF(t *testing.T) {
	s, table, _ := vrfServer(t)
	vs, as := store.NewVRPStore(), store.NewASPAStore()
	engine := validation.NewEngine(vs, as, aspa.NewSelector("upstream", nil), table, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.SetExplainer(&explain.Builder{Engine: engine, ASPA: as})
	rec := httptest.NewRecorder()
	s.Mux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/routes/explain?prefix=0.0.0.0/0&vrf=internet-mobile&rib=loc-rib", nil))
	var resp explain.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	if len(resp.Routes) != 1 || resp.Routes[0].Route.VRF != "internet-mobile" || resp.Routes[0].Route.PeerDistinguisher != "65000:100" {
		t.Errorf("explain routes: %+v", resp.Routes)
	}
	rec = httptest.NewRecorder()
	s.Mux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/routes/explain?prefix=0.0.0.0/0&vrf=global", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Routes) != 1 || resp.Routes[0].Route.VRF != "global" {
		t.Errorf("explain vrf=global: %+v", resp.Routes)
	}
}

// audit takes vrf and rd, limiting totals and rows to those instances, and
// names each peer row's VRF.
func TestAuditVRF(t *testing.T) {
	_, table, res := vrfServer(t)
	mux := http.NewServeMux()
	NewAuditHandler(table, res).RegisterRoutes(mux)
	get := func(q string) (int, audit.RouterAuditReport) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/audit?router="+vrfPeer.String()+q, nil))
		var r audit.RouterAuditReport
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, r
	}
	_, all := get("")
	if all.TotalRoutes != 3 || len(all.Peers) != 3 {
		t.Fatalf("audit: %d routes, %d rows; want 3, 3 (one per instance)", all.TotalRoutes, len(all.Peers))
	}
	var vrfs []string
	for _, p := range all.Peers {
		vrfs = append(vrfs, p.VRF)
	}
	slices.Sort(vrfs)
	if want := []string{"", "global", "internet-mobile"}; !slices.Equal(vrfs, want) {
		t.Errorf("row VRFs %v, want %v", vrfs, want)
	}
	if _, r := get("&vrf=internet-mobile"); r.TotalRoutes != 1 || len(r.Peers) != 1 || r.Peers[0].VRF != "internet-mobile" {
		t.Errorf("vrf=internet-mobile: %+v", r)
	}
	if _, r := get("&rd=65000:300"); r.TotalRoutes != 1 || r.Peers[0].PeerDistinguisher != "65000:300" {
		t.Errorf("rd=65000:300: %+v", r)
	}
	if code, _ := get("&vrf=nope"); code != http.StatusBadRequest {
		t.Errorf("unknown VRF: status %d", code)
	}
}

// impactSource serves fixed records.
type impactSource []impact.Record

func (s impactSource) List(impact.Filter) []impact.Record { return slices.Clone(s) }
func (impactSource) Status() impact.HistoryStatus         { return impact.HistoryStatus{} }

// rtr impact's vrf limits by_peer to those VRFs' peers; an unknown name is
// refused.
func TestImpactVRFParam(t *testing.T) {
	s, _, res := vrfServer(t)
	c := impact.NewCollector(impact.Config{Top: 1}, []*store.Delta{{Update: &store.Update{Cause: store.UpdateCauseRTR, CacheID: "c"}}})
	for _, rd := range []uint64{0, 0, rdMobile} { // the global peer is busier, so by_peer's top 1 is it
		r := &types.Route{Router: vrfRouter, PeerDistinguisher: rd, PeerAddr: vrfPeer, Prefix: netip.MustParsePrefix("0.0.0.0/0"),
			ASPath: []uint32{64530}, RIBType: types.AdjRIBInPre}
		old, upd := *r, *r
		old.SecurityPosture, upd.SecurityPosture = types.PostureUnverified, types.PostureOriginOnly
		c.Add(&old, &upd)
	}
	s.SetImpactHistory(impactSource(c.Finish(impact.PassStats{}, time.Now(), vrfNames{res}, nil)))
	get := func(q string) (int, impact.Response) {
		rec := httptest.NewRecorder()
		s.handleImpact(rec, httptest.NewRequest(http.MethodGet, "/api/v1/rtr/impact"+q, nil))
		var r impact.Response
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, r
	}
	_, all := get("")
	if bp := all.Updates[0].Impact.ByPeer; len(bp) != 1 || bp[0].VRF != "global" {
		t.Errorf("by_peer %+v, want the global peer", bp)
	}
	_, mob := get("?vrf=internet-mobile")
	if bp := mob.Updates[0].Impact.ByPeer; len(bp) != 1 || bp[0].VRF != "internet-mobile" || bp[0].PeerDistinguisher != "65000:100" {
		t.Errorf("vrf=internet-mobile by_peer %+v, want the VRF peer, though it is not in the overall top", bp)
	}
	if code, _ := get("?vrf=nope"); code != http.StatusBadRequest {
		t.Errorf("unknown VRF: status %d", code)
	}
}

// vrfNames is an impact.Resolver naming VRFs with a vrf.Resolver.
type vrfNames struct{ r *vrf.Resolver }

func (vrfNames) CacheID(store.Owner) string                    { return "" }
func (vrfNames) RouterName(netip.Addr) string                  { return "" }
func (n vrfNames) VRFName(router netip.Addr, rd uint64) string { return n.r.Name(router, rd) }
