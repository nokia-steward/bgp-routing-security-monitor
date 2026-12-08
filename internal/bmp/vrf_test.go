package bmp

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

const vrfSplitWarn = "BMP session sends a VRF Loc-RIB but only global-instance Adj-RIB-In peers"

// FRR 10.2.5's pattern, a VRF Loc-RIB (non-zero RD) and global-instance
// Adj-RIB-In routes on one session with no RD-instance peer, is warned about
// once per session. The Initiation hook runs with the new sysName in place.
func TestVRFSplitWarning(t *testing.T) {
	h := newSessionHarness(t, make(chan types.IngestEvent, 64))
	hooked := make(chan string, 4)
	h.l.SetInitiationHook(func(a netip.Addr) { hooked <- a.String() + " " + h.l.RouterName(a) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, _, _ := h.connectFrom(ctx, t, "127.0.0.21")
	const rd = uint64(0x0000fde8_00000064) // 65000:100
	p := netip.MustParsePrefix("198.51.100.0/24")
	global := netip.MustParseAddr("192.0.2.21")
	locRIB := locRIBRouteMonitoring(rd, 0, 65000, updateBody(false, false, nil, []pathNLRI{{0, p}}, nil))

	send(t, client, initiationMsg("frr-pe1"))
	select {
	case got := <-hooked:
		if got != "127.0.0.21 frr-pe1" {
			t.Errorf("Initiation hook saw %q, want the router and its new sysName", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Initiation hook not called")
	}

	send(t, client, locRIB)
	h.next(t)
	if strings.Contains(h.logs.String(), vrfSplitWarn) {
		t.Fatal("warned on a VRF Loc-RIB alone")
	}
	send(t, client, peerUpMsg(global), routeMonitoringMsg(global, p))
	h.next(t)
	send(t, client, routeMonitoringMsg(global, p), locRIB)
	h.next(t)
	h.next(t)
	logs := h.logs.String()
	if n := strings.Count(logs, vrfSplitWarn); n != 1 {
		t.Fatalf("%d warnings, want 1:\n%s", n, logs)
	}
	if !hasLogLine(logs, vrfSplitWarn, "loc_rib_distinguisher=65000:100") {
		t.Errorf("warning does not name the Loc-RIB RD:\n%s", logs)
	}
}

// A router that sends RD-instance peers splits VRFs itself: no warning, nor
// for a session without a VRF Loc-RIB.
func TestVRFSplitNoWarning(t *testing.T) {
	cases := map[string]func(rd uint64, global netip.Addr, p netip.Prefix) [][]byte{
		"rd-instance peers": func(rd uint64, global netip.Addr, p netip.Prefix) [][]byte {
			vrfPeer := netip.MustParseAddr("10.20.0.5")
			return [][]byte{
				routeMonitoringRD(vrfPeer, rd, updateBody(false, false, nil, []pathNLRI{{0, p}}, nil)),
				locRIBRouteMonitoring(rd, 0, 65000, updateBody(false, false, nil, []pathNLRI{{0, p}}, nil)),
				routeMonitoringMsg(global, p),
			}
		},
		"global Loc-RIB": func(_ uint64, global netip.Addr, p netip.Prefix) [][]byte {
			return [][]byte{
				locRIBRouteMonitoring(0, 0, 65000, updateBody(false, false, nil, []pathNLRI{{0, p}}, nil)),
				routeMonitoringMsg(global, p),
			}
		},
	}
	i := 0
	for name, msgs := range cases {
		t.Run(name, func(t *testing.T) {
			i++
			h := newSessionHarness(t, make(chan types.IngestEvent, 64))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			client, _, _ := h.connectFrom(ctx, t, "127.0.0.3"+string(rune('0'+i)))
			global := netip.MustParseAddr("192.0.2.22")
			ms := msgs(0x0000fde8_00000064, global, netip.MustParsePrefix("198.51.100.0/24"))
			send(t, client, append([][]byte{initiationMsg("pe"), peerUpMsg(global)}, ms...)...)
			for range ms {
				h.next(t)
			}
			if strings.Contains(h.logs.String(), vrfSplitWarn) {
				t.Errorf("warned:\n%s", h.logs.String())
			}
		})
	}
}
