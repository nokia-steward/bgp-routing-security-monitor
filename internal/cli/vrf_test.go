package cli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/explain"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/impact"
)

// fields joins s's whitespace-separated fields with single spaces, so table
// rows compare without their padding.
func fields(s string) string { return strings.Join(strings.Fields(s), " ") }

// routes, peers, status, explain, watch and audit send --vrf and --rd; rtr
// impact sends --vrf.
func TestScopeFlagsSent(t *testing.T) {
	var got []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Query())
		switch r.URL.Path {
		case "/api/v1/status":
			io.WriteString(w, `{}`)
		case "/api/v1/routes/explain":
			io.WriteString(w, `{"routes":[{"route":{"prefix":"0.0.0.0/0"}}]}`)
		case "/api/v1/audit":
			io.WriteString(w, `{}`)
		case "/api/v1/rtr/impact":
			io.WriteString(w, `{"updates":[]}`)
		default:
			io.WriteString(w, `[]`)
		}
	}))
	defer srv.Close()
	for _, args := range [][]string{
		{"routes"}, {"peers"}, {"status"}, {"explain", "--prefix", "0.0.0.0/0"}, {"audit", "--router", "10.0.0.1"},
	} {
		got = nil
		runCLI(t, srv, append(args, "--vrf", "internet-mobile,global", "--rd", "65000:3*")...)
		if len(got) == 0 || got[0].Get("vrf") != "internet-mobile,global" || got[0].Get("rd") != "65000:3*" {
			t.Errorf("raven %s sent %v, want vrf and rd", args[0], got)
		}
		// The commands are shared: clear the flags for the tests after.
		runCLI(t, srv, append(args, "--vrf", "", "--rd", "")...)
	}
	got = nil
	runCLI(t, srv, "rtr", "impact", "--vrf", "internet-mobile")
	if len(got) == 0 || got[0].Get("vrf") != "internet-mobile" {
		t.Errorf("raven rtr impact sent %v, want vrf", got)
	}
	runCLI(t, srv, "rtr", "impact", "--vrf", "")
	got = nil
	runWatchOnce(t, srv, "--vrf", "unnamed", "--rd", "65000:300")
	if len(got) == 0 || got[0].Get("vrf") != "unnamed" || got[0].Get("rd") != "65000:300" {
		t.Errorf("raven watch sent %v, want vrf and rd", got)
	}
}

// raven routes has a VRF column: the name, or the raw RD when no configured
// VRF names the instance; the peer column no longer carries the RD.
func TestRoutesVRFColumn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[
 {"prefix":"0.0.0.0/0","router":"192.0.2.1","router_name":"upe1","vrf":"internet-mobile","peer_distinguisher":"65000:100",
  "peer":"0.0.0.0","peer_type":"loc-rib","rib":"loc-rib","origin_asn":64530,"rov":"NotFound","aspa":"Unknown","posture":"unverified"},
 {"prefix":"0.0.0.0/0","router":"192.0.2.1","router_name":"upe1","vrf":"global",
  "peer":"192.0.2.9","peer_type":"global","rib":"adj-rib-in-pre","origin_asn":64530,"rov":"NotFound","aspa":"Unknown","posture":"unverified"},
 {"prefix":"100.64.0.0/22","router":"192.0.2.1","router_name":"upe1","vrf":"","peer_distinguisher":"65000:300",
  "peer":"10.20.0.5","peer_type":"rd","rib":"adj-rib-in-pre","origin_asn":64530,"rov":"NotFound","aspa":"Unknown","posture":"unverified"}]`)
	}))
	defer srv.Close()
	out := fields(runCLI(t, srv, "routes"))
	for _, want := range []string{
		"PREFIX ROUTER VRF PEER RIB",
		"0.0.0.0/0 upe1 internet-mobile - loc-rib AS64530",
		"0.0.0.0/0 upe1 global 192.0.2.9 adj-rib-in-pre AS64530",
		"100.64.0.0/22 upe1 65000:300 10.20.0.5 adj-rib-in-pre AS64530",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("routes lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, " rd ") {
		t.Errorf("routes still puts the RD in the peer column:\n%s", out)
	}
}

// raven watch shows each event's router and VRF.
func TestWatchShowsRouterAndVRF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `data: {"prefix":"0.0.0.0/0","router":"192.0.2.1","router_name":"upe1","vrf":"global","peer":"192.0.2.9",`+
			`"rib":"adj-rib-in-pre","origin_asn":64530,"as_path":[64530],"rov":"NotFound","aspa":"Unknown","posture":"unverified"}`+"\n\n")
		io.WriteString(w, `data: {"prefix":"100.64.0.0/22","router":"192.0.2.2","vrf":"","peer_distinguisher":"65000:300","peer":"10.20.0.5",`+
			`"origin_asn":64530,"as_path":[64530],"rov":"NotFound","aspa":"Unknown","posture":"unverified"}`+"\n\n")
	}))
	defer srv.Close()
	got := strings.Split(strings.TrimSpace(runWatchOnce(t, srv)), "\n")
	want := []string{
		"[unverified] 0.0.0.0/0 via 192.0.2.9 router:upe1 vrf:global rib:adj-rib-in-pre origin:AS64530 AS_PATH:[64530] rov:NotFound ASPA:Unknown posture:unverified",
		"[unverified] 100.64.0.0/22 via 10.20.0.5 router:192.0.2.2 vrf:65000:300 origin:AS64530 AS_PATH:[64530] rov:NotFound ASPA:Unknown posture:unverified",
	}
	if len(got) != len(want) {
		t.Fatalf("watch output %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d:\n got %q\nwant %q", i, got[i], want[i])
		}
	}
}

// raven explain's first line names the VRF and its RD, or the raw RD alone.
func TestExplainShowsVRF(t *testing.T) {
	at := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		ref  explain.RouteRef
		want string
	}{
		{explain.RouteRef{Prefix: "0.0.0.0/0", VRF: "internet-mobile", PeerDistinguisher: "65000:100", PeerType: "loc-rib",
			PeerAddr: "0.0.0.0", PeerASN: 65000, Router: "192.0.2.1", RouterName: "upe1", RIB: "loc-rib"},
			"0.0.0.0/0 vrf internet-mobile (rd 65000:100) peer - (AS65000) router upe1 (192.0.2.1) loc-rib"},
		{explain.RouteRef{Prefix: "0.0.0.0/0", VRF: "global", PeerType: "global", PeerAddr: "192.0.2.9", PeerASN: 64530,
			Router: "192.0.2.1", RIB: "adj-rib-in-pre"},
			"0.0.0.0/0 vrf global peer 192.0.2.9 (AS64530) router 192.0.2.1 adj-rib-in-pre"},
		{explain.RouteRef{Prefix: "0.0.0.0/0", PeerDistinguisher: "65000:300", PeerType: "rd", PeerAddr: "10.20.0.5", PeerASN: 64530,
			Router: "192.0.2.1", RIB: "adj-rib-in-pre"},
			"0.0.0.0/0 rd 65000:300 peer 10.20.0.5 (AS64530) router 192.0.2.1 adj-rib-in-pre"},
	} {
		var b bytes.Buffer
		renderRoute(&b, explain.Explanation{Route: tc.ref}, at)
		if first := fields(strings.SplitN(b.String(), "\n", 2)[0]); first != tc.want {
			t.Errorf("explain header %q, want %q", first, tc.want)
		}
	}
}

// raven status lists routes per VRF, configured names first, and peers and
// status show the VRF column.
func TestStatusByVRF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"version":"t","uptime":"1s","route_table":{"total_routes":4,
 "by_vrf":{"global":1,"unnamed":1,"internet-mobile":2,"internet-home":0}},
 "bmp_peers":[{"router":"192.0.2.1","vrf":"internet-mobile","peer_distinguisher":"65000:100","peer_type":"rd","addr":"10.20.0.5","asn":64530,"state":"up","route_count":2}]}`)
	}))
	defer srv.Close()
	out := runCLI(t, srv, "status")
	if !strings.Contains(fields(out), "By VRF (default view): internet-home 0 internet-mobile 2 global 1 unnamed 1") {
		t.Errorf("status by VRF:\n%s", out)
	}
	if !strings.Contains(fields(out), "ROUTER VRF PEER TYPE") || !strings.Contains(fields(out), "192.0.2.1 internet-mobile 10.20.0.5 rd 64530") {
		t.Errorf("status peers:\n%s", out)
	}
}

// raven rtr impact's peer table has a VRF column and a by-VRF line.
func TestRenderImpactVRF(t *testing.T) {
	rec := sampleImpact(false)
	rec.Impact.ByPeer = append(rec.Impact.ByPeer, impact.PeerImpact{Router: "172.20.20.2", VRF: "", PeerDistinguisher: "65000:300",
		PeerType: "rd", Peer: "10.20.0.5", PeerASN: 64530, RoutesChanged: 1, ByRIB: map[string]int{"adj-rib-in-pre": 1}})
	rec.Impact.ByVRF = []impact.VRFImpact{{VRF: "global", Routes: 1}, {VRF: "unnamed", Routes: 1}}
	var b bytes.Buffer
	renderImpact(&b, impact.Response{Updates: []impact.Record{rec}}, true)
	out := fields(b.String())
	for _, want := range []string{"ROUTER VRF PEER PEER AS", "edge global 10.0.0.1 AS65000", "172.20.20.2 65000:300 10.20.0.5 AS64530",
		"by VRF: global 1, unnamed 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("impact detail lacks %q:\n%s", want, b.String())
		}
	}
}
