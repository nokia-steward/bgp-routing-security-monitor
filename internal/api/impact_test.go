package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/impact"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
)

func TestImpactEndpoint(t *testing.T) {
	s := NewServer(routetable.New(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	get := func(q string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.Mux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/rtr/impact"+q, nil))
		return rec
	}
	if rec := get(""); rec.Code != http.StatusNotImplemented {
		t.Errorf("without a history: %d, want 501", rec.Code)
	}
	h := impact.NewHistory(8)
	now := time.Now()
	for i, routes := range []int{0, 5, 1} {
		h.Push(impact.Record{CacheID: "a", SessionID: 7, SerialTo: uint32(i + 1), EndOfDataAt: now.Add(time.Duration(i-3) * time.Hour),
			Impact: impact.Impact{RoutesChanged: routes}})
	}
	s.SetImpactHistory(h)
	for q, want := range map[string][]uint32{
		"":                            {3, 2, 1},
		"?serial=2":                   {2},
		"?session=7&min_routes=1":     {3, 2},
		"?since=90m":                  {3},
		"?limit=1":                    {3},
		"?cache=b":                    nil,
		"?since=2000-01-01T00:00:00Z": {3, 2, 1},
	} {
		rec := get(q)
		var r impact.Response
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &r) != nil {
			t.Fatalf("%q: %d %s", q, rec.Code, rec.Body)
		}
		var got []uint32
		for _, u := range r.Updates {
			got = append(got, u.SerialTo)
		}
		if !slices.Equal(got, want) || r.History.Held != 3 || r.SchemaVersion != 1 {
			t.Errorf("%q: serials %v, want %v (history %+v)", q, got, want, r.History)
		}
	}
	for _, q := range []string{"?serial=x", "?session=70000", "?since=yesterday", "?since=-1h", "?limit=-1", "?min_routes=a"} {
		if rec := get(q); rec.Code != http.StatusBadRequest {
			t.Errorf("%q: %d, want 400", q, rec.Code)
		}
	}
}
