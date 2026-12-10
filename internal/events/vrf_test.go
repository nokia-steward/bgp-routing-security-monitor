package events

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Webhooks name the route's VRF and BMP peer type.
func TestWebhookPayloadVRF(t *testing.T) {
	a := &WebhookAction{}
	r := &types.Route{Router: netip.MustParseAddr("192.0.2.1"), PeerDistinguisher: 0x0000_fde8_00000064, PeerType: types.PeerTypeLocRIB,
		PeerAddr: netip.IPv4Unspecified(), Prefix: netip.MustParsePrefix("0.0.0.0/0"), RIBType: types.LocRIB}
	b, err := json.Marshal(a.buildPayload(Event{Type: EventTypeNewRoute, Route: r, VRF: "internet-mobile"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"vrf":"internet-mobile"`, `"peer_type":"loc-rib"`, `"peer_distinguisher":"65000:100"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("payload %s lacks %s", b, want)
		}
	}
	// An event without a route has both empty.
	b, _ = json.Marshal(a.buildPayload(Event{Type: EventTypeCacheUnhealthy, CacheName: "c"}))
	if !strings.Contains(string(b), `"vrf":""`) || !strings.Contains(string(b), `"peer_type":""`) {
		t.Errorf("route-less payload %s", b)
	}
}
