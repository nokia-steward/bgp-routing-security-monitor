package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// rovCheckVRPs: AS64500 may announce 192.0.2.0/24 exactly, AS64501 anything
// in 192.0.0.0/16 up to /24.
var rovCheckVRPs = []types.VRP{
	{Prefix: netip.MustParsePrefix("192.0.0.0/16"), ASN: 64501, MaxLength: 24},
	{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: 64500, MaxLength: 24},
}

// getROV is GET /api/v1/rov?query through the server's mux.
func getROV(t *testing.T, s *Server, method, query string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	s.Mux().ServeHTTP(rec, httptest.NewRequest(method, "/api/v1/rov?"+query, nil))
	return rec
}

func vrpCheck(prefix string, asn uint32, maxLen uint8, asnMatch, lengthOK bool) ROVCheckVRP {
	return ROVCheckVRP{VRPResponse{prefix, asn, maxLen}, asnMatch, lengthOK}
}

// /api/v1/rov answers for a pair no router has sent (the table is empty):
// the verdict, its code and reason as a route with that origin gets them,
// the deciding VRP, and every covering VRP marked against the pair.
func TestROVCheck(t *testing.T) {
	s := traceServer(t, rovCheckVRPs) // no routes
	vrp16 := func(match, ok bool) ROVCheckVRP { return vrpCheck("192.0.0.0/16", 64501, 24, match, ok) }
	vrp24 := func(match, ok bool) ROVCheckVRP { return vrpCheck("192.0.2.0/24", 64500, 24, match, ok) }
	for _, tc := range []struct {
		name, query string
		want        ROVCheckResponse
	}{
		{"valid", "prefix=192.0.2.0/24&origin-asn=64500", ROVCheckResponse{
			Prefix: "192.0.2.0/24", OriginASN: 64500, State: "Valid", Code: "valid",
			Reason:       "matches VRP {192.0.2.0/24, AS64500, /24}",
			DecidingVRP:  &VRPResponse{"192.0.2.0/24", 64500, 24},
			CoveringVRPs: []ROVCheckVRP{vrp16(false, true), vrp24(true, true)},
		}},
		{"invalid by origin", "prefix=192.0.2.0/24&origin-asn=64666", ROVCheckResponse{
			Prefix: "192.0.2.0/24", OriginASN: 64666, State: "Invalid", Code: "invalid_origin",
			Reason:       "origin AS64666 not authorized by any covering VRP; nearest VRP 192.0.2.0/24 AS64500 maxLength /24",
			DecidingVRP:  &VRPResponse{"192.0.2.0/24", 64500, 24},
			CoveringVRPs: []ROVCheckVRP{vrp16(false, true), vrp24(false, true)},
		}},
		{"invalid by max length", "prefix=192.0.2.128/25&origin-asn=64500", ROVCheckResponse{
			Prefix: "192.0.2.128/25", OriginASN: 64500, State: "Invalid", Code: "invalid_length",
			Reason:       "prefix length /25 exceeds maxLength /24 of VRP 192.0.2.0/24 AS64500",
			DecidingVRP:  &VRPResponse{"192.0.2.0/24", 64500, 24},
			CoveringVRPs: []ROVCheckVRP{vrp16(false, false), vrp24(true, false)},
		}},
		{"not found", "prefix=198.51.100.0/24&origin-asn=64500", ROVCheckResponse{
			Prefix: "198.51.100.0/24", OriginASN: 64500, State: "NotFound", Code: "not_found",
			Reason:       "no covering VRPs found",
			CoveringVRPs: []ROVCheckVRP{},
		}},
		// Host bits are cleared: ROV is about the network.
		{"host bits", "prefix=192.0.2.77/24&origin-asn=64501", ROVCheckResponse{
			Prefix: "192.0.2.0/24", OriginASN: 64501, State: "Valid", Code: "valid",
			Reason:       "matches VRP {192.0.0.0/16, AS64501, /24}",
			DecidingVRP:  &VRPResponse{"192.0.0.0/16", 64501, 24},
			CoveringVRPs: []ROVCheckVRP{vrp16(true, true), vrp24(false, true)},
		}},
		{"ipv6 not found", "prefix=2001:db8::/32&origin-asn=64500", ROVCheckResponse{
			Prefix: "2001:db8::/32", OriginASN: 64500, State: "NotFound", Code: "not_found",
			Reason: "no covering VRPs found", CoveringVRPs: []ROVCheckVRP{},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := getROV(t, s, http.MethodGet, tc.query)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			var got ROVCheckResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
			// An empty covering list is [] in JSON, not null.
			if !strings.Contains(rec.Body.String(), `"covering_vrps": [`) {
				t.Errorf("covering_vrps not a list: %s", rec.Body)
			}
		})
	}
}

// The verdict is the one the engine gives a route received with that
// prefix and origin, and state is spelt as rov in /api/v1/routes.
func TestROVCheckAgreesWithEngine(t *testing.T) {
	routes := []*types.Route{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASPath: []uint32{64510, 64500}},
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASPath: []uint32{64510, 64666}},
		{Prefix: netip.MustParsePrefix("192.0.2.128/25"), ASPath: []uint32{64510, 64500}},
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), ASPath: []uint32{64510, 64500}},
	}
	for i, r := range routes { // one peer each: a table key is prefix and peer
		r.PeerAddr = netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)})
	}
	s := traceServer(t, rovCheckVRPs, routes...)
	for _, r := range routes {
		q := "prefix=" + r.Prefix.String() + "&origin-asn=" + strconv.FormatUint(uint64(r.OriginASN()), 10)
		rec := getROV(t, s, http.MethodGet, q)
		var got ROVCheckResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: %v (%d %s)", q, err, rec.Code, rec.Body)
		}
		listed, _ := rawRoutes(t, s, url.Values{"prefix": {r.Prefix.String()}, "origin-asn": {strconv.FormatUint(uint64(r.OriginASN()), 10)}})
		var rovField string
		if len(listed) != 1 || json.Unmarshal(listed[0]["rov"], &rovField) != nil || got.State != rovField {
			t.Errorf("%s: state %q, routes rov %s", q, got.State, listed)
		}
		if got.Code != r.ROV.Code.String() || got.Reason != r.ROV.Reason ||
			got.State != r.ROV.State.String() {
			t.Errorf("%s: %s %s %q, engine %s %s %q", q, got.State, got.Code, got.Reason, r.ROV.State, r.ROV.Code, r.ROV.Reason)
		}
	}
}

func TestROVCheckRefuses(t *testing.T) {
	s := traceServer(t, rovCheckVRPs)
	for _, tc := range []struct {
		query, msg string
	}{
		{"origin-asn=64500", "prefix is required"},
		{"prefix=&origin-asn=64500", "prefix is required"},
		{"prefix=nonsense&origin-asn=64500", "invalid prefix"},
		{"prefix=192.0.2.0/33&origin-asn=64500", "invalid prefix"},
		{"prefix=192.0.2.0/24", "origin-asn is required"},
		{"prefix=192.0.2.0/24&origin-asn=", "origin-asn is required"},
		{"prefix=192.0.2.0/24&origin-asn=0", "origin-asn must not be 0"},
		{"prefix=192.0.2.0/24&origin-asn=AS64500", "invalid ASN"},
		{"prefix=192.0.2.0/24&origin-asn=-1", "invalid ASN"},
		{"prefix=192.0.2.0/24&origin-asn=4294967296", "invalid ASN"},
	} {
		rec := getROV(t, s, http.MethodGet, tc.query)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.msg) {
			t.Errorf("%q: %d %q, want 400 with %q", tc.query, rec.Code, rec.Body, tc.msg)
		}
	}
	if rec := getROV(t, s, http.MethodPost, "prefix=192.0.2.0/24&origin-asn=64500"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: status %d, want 405", rec.Code)
	}
	noStore := NewServer(routetable.New(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	if rec := getROV(t, noStore, http.MethodGet, "prefix=192.0.2.0/24&origin-asn=64500"); rec.Code != http.StatusNotImplemented {
		t.Errorf("without a VRP store: status %d, want 501", rec.Code)
	}
}
