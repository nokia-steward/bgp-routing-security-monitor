package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/impact"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

const impactSchemaPath = "../../schema/rtr-impact.v1.json"

// decodeNumbers decodes JSON with numbers as json.Number, as the schema
// checker wants them.
func decodeNumbers(t *testing.T, b []byte) any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

type impactNames struct{}

func (impactNames) CacheID(o store.Owner) string { return "rpki-b:3323" }
func (impactNames) VRFName(_ netip.Addr, rd uint64) string {
	if rd == 0 {
		return "global"
	}
	return ""
}

func (impactNames) RouterName(netip.Addr) string { return "edge" }

// collectedImpact makes records the way raven serve does: an incremental
// update with every list filled, masked changes included, and a full sync
// and an aspa_availability pass.
func collectedImpact() []impact.Record {
	v := types.VRP{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: 65000, MaxLength: 24}
	prevS, prevSerial := uint16(7), uint32(3)
	inc := &store.Update{Cause: store.UpdateCauseRTR, CacheID: "rpki-a:3323", Owner: 1, SessionID: 7,
		PreviousSessionID: &prevS, SerialFrom: &prevSerial, SerialTo: 4, SyncType: "incremental", ProtocolVersion: 2,
		EndOfDataAt: time.Now(), FingerprintFrom: strings.Repeat("a", 32), FingerprintTo: strings.Repeat("b", 32),
		VRPTotalBefore: 2, VRPTotalAfter: 1, ASPATotalBefore: 1, ASPATotalAfter: 1,
		Changes: store.Changes{VRPRemoved: 1, VRPRemovedItems: []types.VRP{v}, ASPAChanged: 1, VRPRemovedHeld: 1, ASPAMasked: 1,
			ASPAItems: []store.ASPAChange{{CustomerASN: 64500, Change: store.ASPAChangeChanged, ProvidersAdded: []uint32{3},
				ProvidersRemoved: []uint32{}, ProvidersBeforeCount: 1, ProvidersAfterCount: 2}},
			MaskedItems: []store.MaskedChange{{Kind: store.MaskedVRPWithdrawn, VRP: v, Holders: 1 << 2},
				{Kind: store.MaskedASPA, CustomerASN: 64500, Holders: 1 << 2}}}}
	full := *inc
	full.SyncType, full.FullSyncReason, full.Changes, full.SerialTo = "full", store.FullSyncReconnect, store.Changes{}, 5
	aspa := &store.Update{Cause: store.UpdateCauseASPAAvailability, CacheID: "rpki-a:3323", SessionID: 7, SerialTo: 5,
		EndOfDataAt: time.Now(), FingerprintFrom: strings.Repeat("b", 32), FingerprintTo: strings.Repeat("b", 32)}
	r := &types.Route{Router: netip.MustParseAddr("172.20.20.2"), PeerAddr: netip.MustParseAddr("10.0.0.1"), PeerASN: 65000,
		Prefix: v.Prefix, ASPath: []uint32{65000, 64496}}
	old, upd := *r, *r
	old.ROV = types.ROVResult{State: types.ROVInvalid, MatchedVRPs: []types.VRP{v}}
	old.SecurityPosture, upd.SecurityPosture = types.PostureOriginInvalid, types.PostureUnverified
	upd.ROV = types.ROVResult{State: types.ROVNotFound}

	var out []impact.Record
	c := impact.NewCollector(impact.Config{}, []*store.Delta{{VRPWithdrawn: []types.VRP{v}, Update: inc}})
	c.Add(&old, &upd)
	out = append(out, c.Finish(impact.PassStats{Candidates: 1, Revalidated: 1, Changed: 1}, time.Now(), impactNames{}, nil)...)
	c = impact.NewCollector(impact.Config{}, []*store.Delta{{Full: true, Update: &full}, {Full: true, Update: aspa}})
	c.Add(&upd, &old)
	out = append(out, c.Finish(impact.PassStats{Full: true}, time.Now(), impactNames{}, func(*store.Update) int { return 1 })...)
	return impact.NewHistory(8).Push(out...)
}

// What raven serve answers, and what the CLI's tests render, is valid against
// schema/rtr-impact.v1.json; and every field the record type has is in it.
func TestImpactContract(t *testing.T) {
	schema := loadSchema(t, impactSchemaPath)
	h := impact.NewHistory(8)
	h.Push(append(collectedImpact(), sampleImpact(true))...)
	resp := impact.Response{SchemaVersion: impact.SchemaVersion, History: h.Status(), Updates: h.List(impact.Filter{})}
	b, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	v := decodeNumbers(t, b)
	for _, e := range schema.validate(v, schema.root, "response") {
		t.Error(e)
	}
	empty, _ := json.Marshal(impact.Response{SchemaVersion: 1, History: impact.NewHistory(4).Status(), Updates: []impact.Record{}})
	for _, e := range schema.validate(decodeNumbers(t, empty), schema.root, "empty response") {
		t.Error(e)
	}
	if !strings.Contains(impactSchemaPath, ".v1.json") || impact.SchemaVersion != 1 {
		t.Error("schema file name and impact.SchemaVersion disagree")
	}
	// Every JSON field of the record's types is in the schema.
	defs := schema.root["$defs"].(map[string]any)
	for def, typ := range map[string]reflect.Type{"record": reflect.TypeOf(impact.Record{}), "records": reflect.TypeOf(impact.Records{}),
		"masked": reflect.TypeOf(impact.Masked{}), "impact": reflect.TypeOf(impact.Impact{})} {
		props := defs[def].(map[string]any)["properties"].(map[string]any)
		for i := range typ.NumField() {
			if !typ.Field(i).IsExported() {
				continue // not part of the JSON
			}
			name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			if _, ok := props[name]; !ok {
				t.Errorf("%s.%s is written but not in %s", def, name, impactSchemaPath)
			}
		}
	}
}
