package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/bmp/bmptest"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/explain"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/rtrtest"
)

// raven serve wires explain to its RTR clients (gaps 8 and 10): the API's
// explanation names the cache that supplied the deciding VRP and the ASPA
// record by its cache_id, the configured address, with its serial and age.
func TestE2EExplainNamesTheCache(t *testing.T) {
	h := startE2E(t, e2eConfig{
		vrps:  []rtrtest.VRP{{Prefix: e2eR, MaxLen: 24, ASN: 65030}},
		aspas: []rtrtest.ASPASet{{Customer: 65030, Providers: []uint32{64999}}},
	})
	h.ready()
	h.announce(bmptest.Route{Prefix: e2eR, ASPath: []uint32{64501, 65030}})
	h.route(e2eR)

	resp, err := http.Get(h.api + "/api/v1/routes/explain?" + url.Values{"prefix": {e2eR.String()}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var r explain.Response
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil || len(r.Routes) != 1 {
		t.Fatalf("explain: %v, %d routes", err, len(r.Routes))
	}
	e := r.Routes[0]
	for _, c := range e.Checks {
		if c.Provenance == nil || len(c.Provenance.Caches) != 1 {
			t.Fatalf("%s provenance %+v, want the one cache", c.Kind, c.Provenance)
		}
		cd := c.Provenance.Caches[0]
		if cd.CacheID != h.cache.Addr() || cd.Serial != h.cache.Serial() || cd.ProtocolVersion != 2 ||
			cd.LastSerialChangeAt == nil || cd.DataAgeNs == nil || *cd.DataAgeNs < 0 {
			t.Errorf("%s cache %+v, want %s at serial %d", c.Kind, cd, h.cache.Addr(), h.cache.Serial())
		}
	}
	if rov := e.Checks[0]; rov.State != "Valid" || !slices.Equal(rov.Provenance.Caches[0].Supplied, []string{"deciding_vrp"}) {
		t.Errorf("rov %s supplied %v", rov.State, rov.Provenance.Caches[0].Supplied)
	}
	if a := e.Checks[1]; a.State != "Invalid" || !slices.Equal(a.Provenance.Caches[0].Supplied, []string{"aspa:AS65030"}) {
		t.Errorf("aspa %s supplied %v", a.State, a.Provenance.Caches[0].Supplied)
	}
}
