package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/explain"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation"
)

func boolp(b bool) *bool { return &b }

// peerGroupServer is raven serve with validation.aspa false and Antoine's
// mobile example as config, the route server rsPeer standing in for the
// mobile CE: one group turns ROV off and ASPA on for it, a later one sets
// its neighbor-role.
func peerGroupServer(t *testing.T) *Server {
	t.Helper()
	cfg := &config.Config{
		Validation: config.ValidationConfig{ROV: true, ASPA: false},
		PeerGroups: []config.PeerGroupConfig{
			{Name: "mobile-no-rov", Match: scope.Config{Peers: []string{"80.81.0.0/16"}}, ROV: boolp(false), ASPA: boolp(true)},
			{Name: "mobile-customers", Match: scope.Config{Peers: []string{rsPeer.String() + "/32"}}, NeighborRole: "customer"},
		},
	}
	s, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// raven serve tracks ASPA data whenever ASPA runs for some peer: with
// validation.aspa false and a group turning it on, the group's routes are
// Unknown (no data) until an RTR v2 sync, verified after it, and every
// other peer's stay NotEvaluated throughout.
func TestPeerGroupASPAOnTracksData(t *testing.T) {
	s := peerGroupServer(t)
	in := singleHop()
	out := singleHop()
	out.PeerAddr = netip.MustParseAddr("192.0.2.77")

	s.ingestRoute(in, 1, 1)
	s.ingestRoute(out, 1, 2)
	checkASPA(t, s, in, types.ASPAUnknown, validation.ASPAReasonNoData, types.PostureNotEvaluated)
	checkASPA(t, s, out, types.ASPANotEvaluated, validation.ASPAReasonDisabled, types.PostureUnverified)

	s.noteASPASource("a", true)
	if !s.engine.ASPAData() || len(s.revalidateCh) != 1 {
		t.Fatalf("after a version 2 sync: data %v, %d revalidation requests; want data and 1", s.engine.ASPAData(), len(s.revalidateCh))
	}
	revalidateNow(t, s)
	checkASPA(t, s, in, types.ASPAValid, "", types.PostureNotEvaluated)
	checkASPA(t, s, out, types.ASPANotEvaluated, validation.ASPAReasonDisabled, types.PostureUnverified)
	if got := s.table.Get(in.Key()); got.ASPA.ProcedureSource != types.ASPASourcePeerGroup {
		t.Errorf("group route: procedure source %s, want peer-group", got.ASPA.ProcedureSource)
	}
}

// /api/v1/routes lists the groups a route's peer matched, in order, and
// omits the field for a peer in none; explain says which group supplied
// each setting, and which came from validation.*.
func TestPeerGroupProvenanceInAPIAndExplain(t *testing.T) {
	s := peerGroupServer(t)
	in := singleHop()
	out := singleHop()
	out.PeerAddr = netip.MustParseAddr("192.0.2.77")
	s.ingestRoute(in, 1, 1)
	s.ingestRoute(out, 1, 2)

	rec := httptest.NewRecorder()
	s.apiSrv.Mux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/routes", nil))
	var routes []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &routes); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	if len(routes) != 2 {
		t.Fatalf("%d routes, want 2", len(routes))
	}
	for _, r := range routes {
		groups, has := r["peer_groups"]
		switch r["peer"] {
		case rsPeer.String():
			if g, _ := groups.([]any); len(g) != 2 || g[0] != "mobile-no-rov" || g[1] != "mobile-customers" {
				t.Errorf("group route: peer_groups %v, want [mobile-no-rov mobile-customers]", groups)
			}
		default:
			if has {
				t.Errorf("route of a peer in no group: peer_groups %v, want omitted", groups)
			}
		}
	}

	explainOf := func(peer netip.Addr) explain.Explanation {
		t.Helper()
		rec := httptest.NewRecorder()
		s.apiSrv.Mux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
			"/api/v1/routes/explain?prefix="+aspaTestPrefix.String()+"&peer="+peer.String(), nil))
		var resp explain.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || len(resp.Routes) != 1 {
			t.Fatalf("explain: %v, %s", err, rec.Body.String())
		}
		return resp.Routes[0]
	}
	st := explainOf(rsPeer).Settings
	want := explain.Settings{
		PeerGroups:   []string{"mobile-no-rov", "mobile-customers"},
		ROV:          explain.Setting{Value: "off", From: "peer group mobile-no-rov"},
		ASPA:         explain.Setting{Value: "on", From: "peer group mobile-no-rov"},
		NeighborRole: explain.Setting{Value: "customer", From: "peer group mobile-customers"},
	}
	if !slices.Equal(st.PeerGroups, want.PeerGroups) || st.ROV != want.ROV || st.ASPA != want.ASPA || st.NeighborRole != want.NeighborRole {
		t.Errorf("group route settings %+v, want %+v", st, want)
	}
	st = explainOf(out.PeerAddr).Settings
	if st.PeerGroups != nil || st.ROV != (explain.Setting{Value: "on", From: "validation.rov"}) ||
		st.ASPA != (explain.Setting{Value: "off", From: "validation.aspa"}) ||
		st.NeighborRole != (explain.Setting{From: "validation.aspa-default-procedure"}) {
		t.Errorf("other route settings %+v", st)
	}
}
