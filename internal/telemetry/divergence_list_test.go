package telemetry

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Write's layout: one JSON document, the metadata first, then one item a
// line in the sample format with first_seen and settled.
func TestDivergenceListWrite(t *testing.T) {
	at := time.Date(2026, 11, 28, 16, 0, 0, 0, time.UTC)
	vrp := keyOf(types.VRP{Prefix: netip.MustParsePrefix("192.0.2.0/24"), MaxLength: 24, ASN: 64500})
	l := &DivergenceList{
		Generated: at, Cache: "c:3323", Reason: ListOnDivergence, Episode: 2, StartedAt: at.Add(-time.Hour),
		Compared: []string{"a:3323", "b:3323", "c:3323"}, Settle: 20 * time.Minute,
		Counts: map[string]int{DivergenceVRPMissing: 1}, Settling: map[string]int{DivergenceASPAMismatch: 1},
		Total: 2, Fingerprint: "3f2a",
		names: []string{"a:3323", "b:3323", "c:3323"},
		items: []ccItem{
			{order: kindOrder(DivergenceVRPMissing), vrp: vrp, members: 7, against: 3, first: at.Add(-time.Hour), settled: true},
			{order: kindOrder(DivergenceASPAMismatch), isASPA: true, cust: 64511, providers: []uint32{174},
				majority: []uint32{174, 3356}, members: 7, against: 3, first: at.Add(-time.Minute)},
		},
	}
	var buf bytes.Buffer
	if err := l.Write(&buf); err != nil {
		t.Fatal(err)
	}
	want := `{
  "metadata": {
    "generated": "2026-11-28T16:00:00Z",
    "reason": "divergence",
    "cache": "c:3323",
    "episode": 2,
    "started_at": "2026-11-28T15:00:00Z",
    "compared": [
      "a:3323",
      "b:3323",
      "c:3323"
    ],
    "settle_ns": 1200000000000,
    "counts": {
      "vrp_missing": 1
    },
    "settling": {
      "aspa_mismatch": 1
    },
    "data_fingerprint": "3f2a",
    "total": 2,
    "truncated": false,
    "items": 2
  },
  "items": [
    {"kind":"vrp_missing","prefix":"192.0.2.0/24","max_length":24,"asn":64500,"agree":["c:3323"],"disagree":["a:3323","b:3323"],"first_seen":"2026-11-28T15:00:00Z","settled":true},
    {"kind":"aspa_mismatch","customer_asn":64511,"providers":[174],"majority_providers":[174,3356],"agree":["c:3323"],"disagree":["a:3323","b:3323"],"first_seen":"2026-11-28T15:59:00Z","settled":false}
  ]
}
`
	if got := buf.String(); got != want {
		t.Errorf("Write:\n%s\nwant:\n%s", got, want)
	}
	if items := l.Items(); len(items) != 2 || items[0].Prefix != "192.0.2.0/24" || !items[0].Settled || items[1].Settled {
		t.Errorf("Items: %+v", items)
	}

	// No items, no episode: an empty list, and no episode or started_at.
	empty := &DivergenceList{Generated: at, Cache: "a:3323", Reason: ListOnSignal, Compared: []string{"a:3323", "b:3323"},
		Counts: map[string]int{}, Settling: map[string]int{}}
	buf.Reset()
	if err := empty.Write(&buf); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Metadata map[string]any `json:"metadata"`
		Items    []any          `json:"items"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, buf.String())
	}
	if doc.Items == nil || len(doc.Items) != 0 || !strings.Contains(buf.String(), `"items": []`) {
		t.Errorf("empty list:\n%s", buf.String())
	}
	if _, ok := doc.Metadata["episode"]; ok {
		t.Errorf("episode in the metadata of a list with no episode:\n%s", buf.String())
	}
	if _, ok := doc.Metadata["started_at"]; ok {
		t.Errorf("started_at in the metadata of a list with no episode:\n%s", buf.String())
	}
}

// threeCaches returns a comparison of a, b and c, all in session at RTR
// version 2, where c lacks nMissing VRPs the others hold, holds nExtra
// they lack, and has its own providers for nASPA customers. The caches'
// data is set directly, as their update callbacks would.
func threeCaches(t *testing.T, nMissing, nExtra, nASPA int) (*CrossCache, [3]*CrossCacheMember) {
	t.Helper()
	cc := NewCrossCache(nil, 0, nil, nil)
	var ms [3]*CrossCacheMember
	for i, name := range []string{"a:3323", "b:3323", "c:3323"} {
		m, err := cc.Add(name, store.NewVRPStore(), store.NewASPAStore())
		if err != nil {
			t.Fatal(err)
		}
		m.inSession, m.version = true, 2
		ms[i] = m
	}
	vrp := func(i int, asn uint32) vrpKey {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)
		if i%3 == 0 { // IPv6 ones among them, which sort apart
			p = netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i >> 8), byte(i)}), 48)
		}
		return keyOf(types.VRP{Prefix: p, MaxLength: uint8(p.Bits()), ASN: asn})
	}
	for i := 0; i < nMissing; i++ {
		ms[0].vrps[vrp(i, 64500)], ms[1].vrps[vrp(i, 64500)] = 1, 1
	}
	for i := 0; i < nExtra; i++ {
		ms[2].vrps[vrp(i, 64501)] = 1
	}
	for i := 0; i < nASPA; i++ {
		cust := uint32(65000 + i)
		ms[0].aspas[cust], ms[1].aspas[cust], ms[2].aspas[cust] = []uint32{174, 3356}, []uint32{174, 3356}, []uint32{174}
	}
	return cc, ms
}

// With a cap, the items kept without holding them all (a heap per kind)
// are those pickTurns takes from the whole sorted list, and the counts are
// of all of them.
func TestCappedDifferencesAreTheFirstInTurn(t *testing.T) {
	cc, ms := threeCaches(t, 40, 7, 5)
	cc.mu.Lock()
	defer cc.mu.Unlock()
	members, all, v2 := cc.comparedLocked()
	now := cc.now()
	settle := cc.settleLocked(members)
	cc.diffLocked(members, all, v2, now)
	full := cc.differencesLocked(ms[2], all, settle, now)
	if len(full) != 52 {
		t.Fatalf("%d differences at c, want 40 + 7 + 5", len(full))
	}
	for _, max := range []int{0, 1, 2, 3, 5, 10, 14, 15, 16, 30, 51, 52, 53, 1000} {
		got, counts, settling, total := cc.cappedDifferencesLocked(ms[2], all, settle, now, max)
		want := full
		if max > 0 {
			want = pickTurns(full, func(it ccItem) int { return it.order }, max)
		}
		if total != 52 || len(counts) != 0 ||
			!reflect.DeepEqual(settling, map[string]int{DivergenceVRPMissing: 40, DivergenceVRPExtra: 7, DivergenceASPAMismatch: 5}) {
			t.Errorf("max %d: total %d counts %v settling %v, want all 52 counted, none settled", max, total, counts, settling)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("max %d: %d items, want the %d pickTurns takes", max, len(got), len(want))
		}
	}
}

// turns gives one to each group in turn, as pickSamples always did.
func TestTurns(t *testing.T) {
	for _, tc := range []struct {
		sizes []int
		n     int
		want  []int
	}{
		{[]int{30, 3}, 10, []int{7, 3}},
		{[]int{30, 3}, 5, []int{3, 2}},
		{[]int{1, 5, 2}, 6, []int{1, 3, 2}},
		{[]int{4, 4, 4}, 7, []int{3, 2, 2}},
		{[]int{2, 2}, 100, []int{2, 2}},
		{[]int{0, 9}, 4, []int{0, 4}},
		{nil, 3, []int{}},
	} {
		if got := turns(tc.sizes, tc.n); !slices.Equal(got, tc.want) {
			t.Errorf("turns(%v, %d) = %v, want %v", tc.sizes, tc.n, got, tc.want)
		}
	}
}

// A list asked for at a sync the comparison has not taken in yet waits for
// it: it is made at the cache's next sync if that sync holds the data asked
// of (its data_fingerprint), and not otherwise, nor after a disconnect.
func TestListAtSyncWaitsForItsData(t *testing.T) {
	cc, ms := threeCaches(t, 3, 0, 0)
	var lists []*DivergenceList
	cc.OnList(func(l *DivergenceList) string { lists = append(lists, l); return "f" }, 0)
	c := ms[2]
	c.Synced(2, "fp1")
	take := func() []*DivergenceList { out := lists; lists = nil; return out }
	take()

	// ahead of the comparison: the list waits for the sync of fp2
	cc.ListAtSync("c:3323", ListOnDataRegressed, "fp2")
	if got := take(); len(got) != 0 {
		t.Fatalf("%d lists before the sync was taken in", len(got))
	}
	c.Synced(2, "fp2")
	got := take()
	if len(got) != 1 || got[0].Cache != "c:3323" || got[0].Reason != ListOnDataRegressed || got[0].Fingerprint != "fp2" ||
		got[0].Len() != 3 || got[0].Total != 3 || got[0].Truncated {
		t.Fatalf("lists at the sync of fp2: %+v, want one of c's 3 differences as of fp2", got)
	}
	// once only
	c.Synced(2, "fp2")
	if got := take(); len(got) != 0 {
		t.Errorf("%d lists at a later sync", len(got))
	}

	// the next sync holds other data: no list
	cc.ListAtSync("c:3323", ListOnDataRegressed, "fp3")
	c.Synced(2, "fp4")
	if got := take(); len(got) != 0 {
		t.Errorf("a list asked of fp3 made at the sync of fp4: %+v", got[0])
	}

	// a disconnect drops the waiting list, even if the next session
	// brings the same data
	cc.ListAtSync("c:3323", ListOnDataRegressed, "fp5")
	c.Disconnected()
	c.Synced(2, "fp5")
	if got := take(); len(got) != 0 {
		t.Errorf("a list made after a disconnect: %+v", got[0])
	}

	// the comparison already holds the data: the list is made at once
	cc.ListAtSync("c:3323", ListOnDataRegressed, "fp5")
	if got := take(); len(got) != 1 || got[0].Fingerprint != "fp5" {
		t.Errorf("lists for the data the comparison holds: %+v, want one, at once", got)
	}

	// no fingerprint: nothing to match, no list, now or later
	cc.ListAtSync("c:3323", ListOnDataRegressed, "")
	c.Synced(2, "")
	if got := take(); len(got) != 0 {
		t.Errorf("a list with no fingerprint to match: %+v", got[0])
	}
}
