package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/impact"
)

func sampleImpact(approx bool) impact.Record {
	full, reason, from := "full", "reconnect", uint32(9)
	prev := uint16(49804)
	fp := "0123456789abcdef0123456789abcdef"
	vrp := impact.VRP{Prefix: "192.0.2.0/24", ASN: 65000, MaxLength: 24}
	lost := []impact.Transition{{Dimension: "rov", From: "invalid", To: "not_found", Routes: 2}}
	return impact.Record{
		SchemaVersion: 1, UpdateID: "localhost:3323/3933/0", Seq: 1, Cause: "rtr_update", CacheID: "localhost:3323", SessionID: 3933,
		PreviousSessionID: &prev, SessionChanged: true, SerialFrom: &from, SerialTo: 0, SyncType: &full, FullSyncReason: &reason,
		ProtocolVersion: 2, EndOfDataAt: time.Date(2026, 12, 4, 19, 7, 38, 0, time.UTC),
		RevalidatedAt: time.Date(2026, 12, 4, 19, 7, 39, 0, time.UTC), AnomalyWindow: impact.WindowExcludedFullSync,
		Records: impact.Records{DataFingerprintFrom: &fp, DataFingerprintTo: fp, ASPA: impact.ASPARecords{Items: []impact.ASPAItem{}},
			VRP: impact.VRPRecords{Withdrawn: 3, TotalBefore: 10, TotalAfter: 7, WithdrawnItems: []impact.VRP{vrp},
				AnnouncedItems: []impact.VRP{}, ItemsTruncated: true}},
		Masked: impact.Masked{CachesCompared: 1, VRPWithdrawnStillHeld: 1,
			Items: []impact.MaskedItem{{Kind: "vrp_withdrawn", VRP: &vrp, HeldBy: []string{"rpki-b:3323"}}}},
		Impact: impact.Impact{Attribution: "exact", SharedWith: []string{}, RoutesChanged: 2, DefaultViewRoutesChanged: 1,
			Pass:        impact.Pass{Mode: "full", Candidates: 18, Revalidated: 18, Changed: 2},
			Classes:     impact.Classes{CoverageLost: 2},
			Transitions: lost,
			TopVRPs:     []impact.VRPImpact{{VRP: vrp, Change: "withdrawn", Routes: 2}},
			ByVRF:       []impact.VRFImpact{{VRF: "global", Routes: 2}},
			ByPeer: []impact.PeerImpact{{Router: "172.20.20.2", RouterName: "edge", VRF: "global", PeerType: "global", Peer: "10.0.0.1", PeerASN: 65000, RoutesChanged: 1,
				ByRIB: map[string]int{"adj-rib-in-pre": 1}, Transitions: lost}},
			TopPrefixes:         []impact.PrefixImpact{{Prefix: "192.0.2.0/24", OriginASN: 64496, Routes: 2, Transitions: []string{"rov:invalid->not_found"}}},
			TopOriginASNs:       []impact.ASNImpact{{ASN: 64496, Routes: 2}},
			TopListsApproximate: approx,
		},
	}
}

func TestRenderImpact(t *testing.T) {
	var list, detail, approx bytes.Buffer
	resp := impact.Response{SchemaVersion: 1, Updates: []impact.Record{sampleImpact(false)}}
	renderImpact(&list, resp, false)
	renderImpact(&detail, resp, true)
	renderImpact(&approx, impact.Response{Updates: []impact.Record{sampleImpact(true)}}, true)
	for _, want := range []string{"49804→3933", "9→0", "full (reconnect)", "+0/-3", "rov invalid→not_found (2)"} {
		if !strings.Contains(list.String(), want) {
			t.Errorf("list lacks %q:\n%s", want, list.String())
		}
	}
	for _, want := range []string{"RTR update localhost:3323/3933/0", "anomaly window: excluded", "data fingerprint 0123456789abcdef0123456789abcdef: unchanged",
		"10 → 7", "VRPs withdrawn (3, first 1)", "still held by rpki-b:3323", "coverage_lost 2",
		"RECORDS THAT MOVED THE MOST ROUTES", "edge", "TOP ORIGIN ASNS  AS64496 (2)"} {
		if !strings.Contains(detail.String(), want) {
			t.Errorf("detail lacks %q:\n%s", want, detail.String())
		}
	}
	if strings.Contains(detail.String(), "(approx.)") || !strings.Contains(approx.String(), "TOP PREFIXES (approx.)") ||
		!strings.Contains(approx.String(), "RECORDS THAT MOVED THE MOST ROUTES (approx.)") ||
		!strings.Contains(approx.String(), "TOP ORIGIN ASNS (approx.)") {
		t.Errorf("(approx.) marking wrong:\n%s", approx.String())
	}
	var none bytes.Buffer
	renderImpact(&none, impact.Response{History: impact.HistoryStatus{Capacity: 256}}, false)
	if !strings.Contains(none.String(), "no RTR update matches") {
		t.Errorf("empty: %q", none.String())
	}
}
