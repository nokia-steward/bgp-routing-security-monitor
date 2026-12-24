package events

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// A flowspec action's approval request names the router and the RIB of the
// event's route, under the same keys and with the same values as a webhook
// action's payload.
func TestFlowspecApprovalNamesRouterAndRIB(t *testing.T) {
	bodies := make(chan map[string]any, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var b map[string]any
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
		}
		bodies <- b
	}))
	defer srv.Close()

	route := newRoute("192.0.2.0/24")
	route.Router = netip.MustParseAddr("198.51.100.1")
	route.PeerAddr = netip.IPv4Unspecified()
	route.RIBType = types.LocRIB
	event := Event{ID: "event-1", Type: EventTypeNewRoute, Route: route, RouterID: route.Router.String()}

	var got []map[string]any
	for _, ac := range []config.ActionConfig{
		{Type: "flowspec", DryRun: true, ApprovalWebhook: srv.URL},
		{Type: "webhook", URL: srv.URL},
	} {
		action, _, err := buildAction(ac, "rule", slog.New(slog.DiscardHandler), &buildOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := action.Execute(context.Background(), event); err != nil {
			t.Fatal(err)
		}
		got = append(got, <-bodies)
	}
	approval, webhook := got[0], got[1]
	if approval["router_id"] != "198.51.100.1" || approval["rib"] != "loc-rib" || approval["dry_run"] != true {
		t.Errorf("approval request %v, want router_id 198.51.100.1, rib loc-rib and dry_run true", approval)
	}
	for _, key := range []string{"router_id", "rib", "prefix", "peer_addr", "origin_asn"} {
		if approval[key] != webhook[key] {
			t.Errorf("%s: approval %v, webhook %v", key, approval[key], webhook[key])
		}
	}
}
