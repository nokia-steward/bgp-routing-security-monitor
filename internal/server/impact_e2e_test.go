package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/bmp/bmptest"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/events"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/impact"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/rtrtest"
)

func impactRecords(t *testing.T, h *e2e, q url.Values) impact.Response {
	t.Helper()
	resp, err := http.Get(h.api + "/api/v1/rtr/impact?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/v1/rtr/impact: %s", resp.Status)
	}
	var r impact.Response
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

// raven serve reports each RTR update's impact through the revalidation pass
// the update asked for: the API's record names the cache, session and serial,
// the withdrawn VRP and the route it moved from Valid to NotFound (coverage
// lost), and an rtr_update_impact rule fires with the same update_id.
func TestE2EUpdateImpact(t *testing.T) {
	one := 1
	vrp := rtrtest.VRP{Prefix: e2eR, MaxLen: 24, ASN: 65030}
	h := startE2E(t, e2eConfig{
		vrps:  []rtrtest.VRP{vrp},
		aspas: []rtrtest.ASPASet{{Customer: 65030, Providers: []uint32{64501}}},
		rules: []config.RuleConfig{webhookRule("impact", config.TriggerConfig{Type: "rtr_update_impact", MinCoverageLost: &one})},
	})
	h.ready()
	h.announce(bmptest.Route{Prefix: e2eR, ASPath: []uint32{64501, 65030}})
	if r := h.route(e2eR); r.ROV.State.String() != "Valid" {
		t.Fatalf("route ROV %s before the update, want Valid", r.ROV.State)
	}

	// The first sync, and the ASPA verification it turned on, have records.
	first := impactRecords(t, h, url.Values{})
	causes := map[string]bool{}
	for _, r := range first.Updates {
		causes[r.Cause] = true
	}
	if !causes["rtr_update"] || !causes["aspa_availability"] {
		t.Errorf("records before the update: %+v, want the first sync and aspa_availability", first.Updates)
	}

	serial := h.rtrUpdate(rtrtest.Delta{WithdrawVRPs: []rtrtest.VRP{vrp}})
	resp := impactRecords(t, h, url.Values{"serial": {strconv.Itoa(int(serial))}})
	if len(resp.Updates) != 1 || resp.SchemaVersion != 1 || resp.History.Capacity != impact.DefaultHistory {
		t.Fatalf("response = %+v", resp)
	}
	r := resp.Updates[0]
	im := r.Impact
	if r.CacheID != h.cache.Addr() || r.SessionID != 9 || *r.SyncType != "incremental" || *r.SerialFrom != serial-1 ||
		r.Records.VRP.Withdrawn != 1 || len(r.Records.VRP.WithdrawnItems) != 1 {
		t.Errorf("record = %+v", r)
	}
	if im.RoutesChanged != 1 || im.Classes.CoverageLost != 1 || im.Attribution != impact.AttributionExact ||
		len(im.TopVRPs) != 1 || im.TopVRPs[0].Change != "withdrawn" || im.TopVRPs[0].Routes != 1 ||
		len(im.ByPeer) != 1 || im.ByPeer[0].Peer != h.peer.Addr.String() || im.ByPeer[0].RouterName != "e2e-router" {
		t.Errorf("impact = %+v", im)
	}
	found := false
	for _, tr := range im.Transitions {
		found = found || tr == impact.Transition{Dimension: "rov", From: "valid", To: "not_found", Routes: 1}
	}
	if !found {
		t.Errorf("transitions %+v, want rov valid→not_found", im.Transitions)
	}

	posts := h.hooks.await(t, 1, "the rtr_update_impact webhook", func(p webhookPost) bool { return p.Rule == "impact" })
	ids, _ := posts[0].Body["update_ids"].([]any)
	if posts[0].Body["type"] != string(events.EventTypeRTRUpdateImpact) || len(ids) != 1 || ids[0] != r.UpdateID {
		t.Errorf("webhook body %v, want rtr_update_impact for %s", posts[0].Body, r.UpdateID)
	}
	// The first sync moved no route: it did not reach the threshold.
	if n := len(h.hooks.matching(func(p webhookPost) bool { return p.Rule == "impact" })); n != 1 {
		t.Errorf("%d impact webhooks, want 1", n)
	}
}
