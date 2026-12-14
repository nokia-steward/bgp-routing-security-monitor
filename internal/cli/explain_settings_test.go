package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/explain"
)

// raven explain shows the peer groups a route's peer matched and where each
// setting came from; a route of a peer in no group gets no such lines.
func TestExplainShowsPeerGroupSettings(t *testing.T) {
	e := explain.Explanation{
		Route: explain.RouteRef{Prefix: "203.0.113.0/24", PeerAddr: "10.20.1.1", PeerASN: 65001, RIB: "adj-rib-in-pre"},
		Settings: explain.Settings{
			PeerGroups:   []string{"mobile-no-rov", "mobile-customers"},
			ROV:          explain.Setting{Value: "off", From: "peer group mobile-no-rov"},
			ASPA:         explain.Setting{Value: "on", From: "validation.aspa"},
			NeighborRole: explain.Setting{Value: "customer", From: "peer group mobile-customers"},
		},
	}
	var b bytes.Buffer
	renderRoute(&b, e, time.Unix(0, 0))
	for _, want := range []string{
		"  peer groups mobile-no-rov, mobile-customers\n",
		"    rov off from peer group mobile-no-rov   aspa on from validation.aspa   neighbor-role customer from peer group mobile-customers\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, b.String())
		}
	}

	e.Settings = explain.Settings{}
	b.Reset()
	renderRoute(&b, e, time.Unix(0, 0))
	if strings.Contains(b.String(), "peer groups") {
		t.Errorf("no groups, yet:\n%s", b.String())
	}
}

// With private-origin-as set, raven explain names it and the mode, and the
// ROV section the AS validated as.
func TestExplainShowsPrivateOrigin(t *testing.T) {
	e := explain.Explanation{
		Route: explain.RouteRef{Prefix: "192.0.2.0/24", PeerAddr: "10.20.1.1", PeerASN: 64496, RIB: "adj-rib-in-pre"},
		Settings: explain.Settings{
			PeerGroups:        []string{"dia"},
			ROV:               explain.Setting{Value: "on", From: "validation.rov"},
			ASPA:              explain.Setting{Value: "on", From: "validation.aspa"},
			NeighborRole:      explain.Setting{From: "validation.aspa-default-procedure"},
			PrivateOriginAS:   explain.Setting{Value: "64500", From: "peer group dia"},
			PrivateOriginMode: explain.Setting{Value: "nearest-public", From: "default"},
		},
		Checks: []explain.Check{{Kind: explain.KindROV, Name: "rov", State: "Valid",
			ROV: &explain.ROVDetail{OriginASN: 65001, OriginSource: "substituted", ValidatedOriginASN: 64500}}},
	}
	var b bytes.Buffer
	renderRoute(&b, e, time.Unix(0, 0))
	for _, want := range []string{
		"    private-origin-as AS64500 from peer group dia   private-origin-mode nearest-public from default\n",
		"origin      AS65001, a private AS from AS_PATH\n",
		"validated   as AS64500",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, b.String())
		}
	}
}
