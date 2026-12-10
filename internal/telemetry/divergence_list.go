package telemetry

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/dump"
)

// The list of a cache's differences.
//
// A divergence record names at most maxSamples of the items a cache
// disagrees on, and is written once per episode. A DivergenceList holds all
// of them as of one moment, settled or still settling, for a file beside
// the NDJSON stream: the stream stays one short line a record whatever the
// size of the incident. The comparison makes one when a divergence episode
// opens, when a cache returns to earlier data (ListAtSync) and on demand
// (ListAll), and hands it to the function set with OnList.

// Why a DivergenceList was made: its Reason.
const (
	ListOnDivergence    = "divergence"
	ListOnDataRegressed = "data_regressed"
	ListOnSignal        = "signal"
)

// ccItem is one difference attributed to a cache, in the comparison's own
// terms: about 150 bytes, with no string in it, where a sample holds its
// prefix and the names of the caches. A list of a few hundred thousand of
// them is made with the comparison locked, and turned into samples only as
// it is written.
type ccItem struct {
	order               int // the kind, as an index of DivergenceKinds
	isASPA              bool
	vrp                 vrpKey
	cust                uint32
	providers, majority []uint32
	members             uint64 // the caches compared on the item
	against             uint64 // those of them that do not hold what the cache holds
	first               time.Time
	settled             bool
}

// eachDifferenceLocked hands fn every difference attributed to m, in no
// order. settled says which have kept their shape for longer than settle:
// the ones a divergence record counts. Without full an ASPA item has no
// providers or majority: enough to count it. The item is fn's only for the
// call: fn copies what it keeps.
func (c *CrossCache) eachDifferenceLocked(m *CrossCacheMember, all uint64, settle time.Duration, now time.Time, full bool, fn func(*ccItem)) {
	// one item, filled in for each difference: fn copies what it keeps,
	// and a million differences are not a million allocations
	var it ccItem
	for k, d := range c.vrpDiffs {
		mask, kind := d.attribution()
		if mask&m.bit == 0 {
			continue
		}
		same := d.holders
		if d.holders&m.bit == 0 {
			same = all &^ d.holders
		}
		it = ccItem{
			order: kindOrder(kind), vrp: k, members: all, against: all &^ same,
			first: d.first, settled: now.Sub(d.first) > settle,
		}
		fn(&it)
	}
	for cust, d := range c.aspaDiffs {
		for _, a := range d.attribution() {
			if a.mask&m.bit == 0 {
				continue
			}
			var same uint64
			for _, g := range d.groups {
				if g.mask&m.bit != 0 {
					same = g.mask
				}
			}
			it = ccItem{
				order: kindOrder(a.kind), isASPA: true, cust: cust, members: d.members, against: d.members &^ same,
				first: d.first, settled: now.Sub(d.first) > settle,
			}
			if full {
				it.providers = slices.Clone(m.aspas[cust])
				if maj := d.majority(); maj >= 0 && len(d.groups[maj].providers) > 0 {
					it.majority = slices.Clone(d.groups[maj].providers)
				}
			}
			fn(&it)
		}
	}
}

// compareItems orders items by kind and then by item.
func compareItems(a, b *ccItem) int {
	if a.order != b.order {
		return cmp.Compare(a.order, b.order)
	}
	if a.isASPA {
		return cmp.Compare(a.cust, b.cust)
	}
	return compareVRPKeys(a.vrp, b.vrp)
}

// keeper keeps, of the differences handed to add, at most max of each kind
// (all of them with max 0): the first in order, in a heap of each kind
// with its largest item on top. It counts every one it is handed, by kind
// and settled or not. A cache with a million differences then costs the
// comparison's lock one pass over them, not a million items to sort.
type keeper struct {
	max      int
	all      []ccItem   // max 0
	kept     [][]ccItem // by kind
	perKind  []int
	nSettled []int
}

func newKeeper(max int) *keeper {
	n := len(DivergenceKinds)
	return &keeper{max: max, kept: make([][]ccItem, n), perKind: make([]int, n), nSettled: make([]int, n)}
}

// add counts it, and keeps a copy of it while it is among the first max of
// its kind.
func (k *keeper) add(it *ccItem) {
	o := it.order
	k.perKind[o]++
	if it.settled {
		k.nSettled[o]++
	}
	switch h := k.kept[o]; {
	case k.max <= 0:
		k.all = append(k.all, *it)
	case len(h) < k.max:
		k.kept[o] = append(h, *it)
		siftUp(k.kept[o], len(h))
	case compareItems(it, &h[0]) < 0:
		h[0] = *it
		siftDown(h, 0)
	}
}

// items returns at most max of the items handed to add (all of them with
// max 0), sorted by kind and then by item. Past max they are taken from
// each kind in turn, as pickSamples takes a record's samples, so that a
// flood of one kind does not crowd out the others; within a kind they are
// the first in order. Call it once: it takes the heaps apart.
func (k *keeper) items() []ccItem {
	items := k.all
	if k.max > 0 {
		total := 0
		for _, n := range k.perKind {
			total += n
		}
		items = make([]ccItem, 0, min(total, k.max))
		quota := turns(k.perKind, k.max)
		for o, h := range k.kept {
			for len(h) > quota[o] { // the largest out
				h[0] = h[len(h)-1]
				h = h[:len(h)-1]
				siftDown(h, 0)
			}
			items = append(items, h...)
		}
	}
	slices.SortFunc(items, func(a, b ccItem) int { return compareItems(&a, &b) })
	return items
}

// counts returns how many items add was handed, by kind, settled (counts)
// and not (settling), and in all.
func (k *keeper) counts() (counts, settling map[string]int, total int) {
	counts, settling = map[string]int{}, map[string]int{}
	for o, n := range k.perKind {
		total += n
		if k.nSettled[o] > 0 {
			counts[DivergenceKinds[o]] = k.nSettled[o]
		}
		if n > k.nSettled[o] {
			settling[DivergenceKinds[o]] = n - k.nSettled[o]
		}
	}
	return counts, settling, total
}

// episodeLocked works out, in one pass over m's differences, what opening
// m's divergence episode needs: the record's samples (at most maxSamples
// of the settled differences, taken from each kind in turn, the first of
// each), the caches that its settled split differences are split with, and,
// with OnList, the differences for the list, as listLocked keeps them.
func (c *CrossCache) episodeLocked(m *CrossCacheMember, all uint64, settle time.Duration, now time.Time) (samples []ccItem, splitWith uint64, list *keeper) {
	settled := newKeeper(maxSamples)
	if c.list != nil {
		list = newKeeper(c.listMax)
	}
	c.eachDifferenceLocked(m, all, settle, now, true, func(it *ccItem) {
		if list != nil {
			list.add(it)
		}
		if !it.settled {
			return
		}
		if kind := DivergenceKinds[it.order]; kind == DivergenceVRPSplit || kind == DivergenceASPASplit {
			splitWith |= it.against
		}
		settled.add(it)
	})
	return settled.items(), splitWith, list
}

// siftUp and siftDown keep h a heap with its largest item (compareItems)
// at the top.
func siftUp(h []ccItem, i int) {
	for i > 0 {
		p := (i - 1) / 2
		if compareItems(&h[i], &h[p]) <= 0 {
			return
		}
		h[i], h[p] = h[p], h[i]
		i = p
	}
}

func siftDown(h []ccItem, i int) {
	for {
		l, big := 2*i+1, i
		if l < len(h) && compareItems(&h[l], &h[big]) > 0 {
			big = l
		}
		if r := l + 1; r < len(h) && compareItems(&h[r], &h[big]) > 0 {
			big = r
		}
		if big == i {
			return
		}
		h[i], h[big] = h[big], h[i]
		i = big
	}
}

// sample is the item as a divergence record's sample. names gives the
// caches of a mask.
func (it *ccItem) sample(names func(uint64) []string) DivergenceSample {
	s := DivergenceSample{Kind: DivergenceKinds[it.order]}
	if it.isASPA {
		cust := it.cust
		s.CustomerASN, s.Providers, s.MajorityProviders = &cust, it.providers, it.majority
	} else {
		maxLen, asn := it.vrp.maxLen, it.vrp.asn
		s.Prefix, s.MaxLength, s.ASN = it.vrp.prefix().String(), &maxLen, &asn
	}
	s.Agree, s.Disagree = names(it.members&^it.against), names(it.against)
	return s
}

// DivergenceItem is one item of a DivergenceList: a divergence record's
// sample, with when the difference took its present shape and whether it
// has settled.
type DivergenceItem struct {
	DivergenceSample
	// FirstSeen is when the difference was first seen in its present shape
	// (the caches compared, and which of them hold what).
	FirstSeen time.Time `json:"first_seen"`
	// Settled says that the difference has lasted longer than the settle
	// window: it is one of those a divergence record counts.
	Settled bool `json:"settled"`
}

// DivergenceList is the differences attributed to one cache at one moment,
// at most the cap of OnList of them, and how many there are in all.
type DivergenceList struct {
	Generated time.Time
	Cache     string
	// Reason is why the list was made: ListOnDivergence, ListOnDataRegressed
	// or ListOnSignal.
	Reason string
	// Episode and StartedAt are those of the cache's open divergence
	// episode; Episode is 0 when it has none.
	Episode   int
	StartedAt time.Time
	Compared  []string
	Settle    time.Duration
	// Counts are the settled differences by kind, as a divergence record's
	// counts; Settling are those still inside the settle window. Both count
	// every difference, those past the cap of OnList included.
	Counts, Settling map[string]int
	// Total is the number of differences; the list holds Len of them, fewer
	// when Truncated (the cap of OnList).
	Total     int
	Truncated bool
	// Fingerprint is the cache's data_fingerprint as of the sync the
	// comparison last took in from it: the data the list is of.
	Fingerprint string

	names []string // every cache of the comparison, by bit
	items []ccItem
}

// listLocked makes the list of m's differences as of now, or returns nil
// when m is not compared with any other cache. At most c.listMax items are
// kept (0: all of them).
func (c *CrossCache) listLocked(m *CrossCacheMember, reason string) *DivergenceList {
	members, all, v2 := c.comparedLocked()
	if !m.inSession || len(members) < 2 {
		return nil
	}
	now := c.now()
	settle := c.settleLocked(members)
	c.diffLocked(members, all, v2, now)
	k := newKeeper(c.listMax)
	c.eachDifferenceLocked(m, all, settle, now, true, k.add)
	return c.newListLocked(m, reason, all, settle, now, k)
}

// newListLocked makes the list of m's differences that k kept, worked out
// for the caches of all, settle and now.
func (c *CrossCache) newListLocked(m *CrossCacheMember, reason string, all uint64, settle time.Duration, now time.Time, k *keeper) *DivergenceList {
	l := &DivergenceList{
		Generated: now.UTC(), Cache: m.name, Reason: reason, Compared: c.names(all), Settle: settle,
		Fingerprint: m.fingerprint,
	}
	l.items = k.items()
	l.Counts, l.Settling, l.Total = k.counts()
	l.Truncated = len(l.items) < l.Total
	if m.episode != nil {
		l.Episode, l.StartedAt = m.episode.n, m.episode.started.UTC()
	}
	for _, o := range c.members {
		l.names = append(l.names, o.name)
	}
	return l
}

// Len is the number of items.
func (l *DivergenceList) Len() int { return len(l.items) }

// namer returns the caches of a mask, keeping each answer: a list has a few
// distinct masks and may have very many items.
func (l *DivergenceList) namer() func(uint64) []string {
	seen := map[uint64][]string{}
	return func(mask uint64) []string {
		if out, ok := seen[mask]; ok {
			return out
		}
		out := []string{}
		for i, name := range l.names {
			if mask&(1<<i) != 0 {
				out = append(out, name)
			}
		}
		seen[mask] = out
		return out
	}
}

func (l *DivergenceList) item(i int, names func(uint64) []string) DivergenceItem {
	it := &l.items[i]
	return DivergenceItem{DivergenceSample: it.sample(names), FirstSeen: it.first.UTC(), Settled: it.settled}
}

// Items returns the items, sorted by kind and then by item.
func (l *DivergenceList) Items() []DivergenceItem {
	names := l.namer()
	out := make([]DivergenceItem, len(l.items))
	for i := range l.items {
		out[i] = l.item(i, names)
	}
	return out
}

// listMetadata is the "metadata" member of a list as Write writes it.
type listMetadata struct {
	Generated time.Time      `json:"generated"`
	Reason    string         `json:"reason"`
	Cache     string         `json:"cache"`
	Episode   int            `json:"episode,omitempty"`
	StartedAt *time.Time     `json:"started_at,omitempty"`
	Compared  []string       `json:"compared"`
	SettleNS  time.Duration  `json:"settle_ns"`
	Counts    map[string]int `json:"counts"`
	Settling  map[string]int `json:"settling"`
	// DataFingerprint is the cache's data_fingerprint as of the sync the
	// list is of.
	DataFingerprint string `json:"data_fingerprint,omitempty"`
	Total           int    `json:"total"`
	Truncated       bool   `json:"truncated"`
	Items           int    `json:"items"`
}

// Write writes the list as one JSON document: a "metadata" object, then
// "items", one item a line, each a divergence record's sample with
// first_seen and settled. The metadata's "items" is their number, so that a
// reader can tell a whole file from a cut one; "total" is the number of
// differences, and "truncated" says that the list holds fewer (the cap of
// OnList).
func (l *DivergenceList) Write(w io.Writer) error {
	md := listMetadata{
		Generated: l.Generated, Reason: l.Reason, Cache: l.Cache, Episode: l.Episode, Compared: l.Compared,
		SettleNS: l.Settle, Counts: l.Counts, Settling: l.Settling, DataFingerprint: l.Fingerprint,
		Total: l.Total, Truncated: l.Truncated, Items: len(l.items),
	}
	if l.Episode != 0 {
		md.StartedAt = &l.StartedAt
	}
	head, err := json.MarshalIndent(md, "  ", "  ")
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	fmt.Fprintf(bw, "{\n  \"metadata\": %s,\n", head)
	names := l.namer()
	dump.WriteList(bw, "items", len(l.items), true, func(i int) string {
		line, merr := json.Marshal(l.item(i, names))
		if merr != nil && err == nil {
			err = merr
		}
		return string(line)
	})
	fmt.Fprintf(bw, "}\n")
	if ferr := bw.Flush(); ferr != nil {
		return ferr
	}
	return err
}

// OnList sets fn to be handed every list of differences the comparison
// makes: one for a cache when its divergence episode opens, and those asked
// for with ListAtSync and ListAll. fn returns the name of the file the list
// goes to, which the divergence record carries as items_file, or "" when
// it goes nowhere. It runs with the comparison locked, on an RTR client's
// goroutine or the caller's of ListAtSync and ListAll: it must not block,
// and so not write the file itself. Without fn no list is made. A list
// holds at most maxItems differences (0: all), taken from each kind in
// turn; its counts and Total still count them all. Call before any client
// starts.
func (c *CrossCache) OnList(fn func(*DivergenceList) string, maxItems int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.list, c.listMax = fn, max(0, maxItems)
}

// ListAll makes the list of every compared cache's differences as of now,
// one a cache, a cache with none included, and returns how many it made: 0
// when fewer than two caches are compared, or without OnList.
func (c *CrossCache) ListAll(reason string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.list == nil {
		return 0
	}
	n := 0
	for _, m := range c.members {
		if l := c.listLocked(m, reason); l != nil {
			c.list(l)
			n++
		}
	}
	return n
}

// ListAtSync makes the list of cache's differences as of the sync whose
// record carries fingerprint (its data_fingerprint): now when the cache's
// side of the comparison already holds that data, else at its next sync
// callback if that sync holds it. A sync's record is written before the
// client's update and sync callbacks run, so whoever reads the record may
// be ahead of the comparison. A list that waits is made only of the data it
// was asked for: when the next sync holds other data (a reader further
// behind than one sync), or when the cache disconnects first, it is not
// made, and that is logged. With no fingerprint there is nothing to match,
// and no list.
func (c *CrossCache) ListAtSync(cache, reason, fingerprint string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.byName[cache]
	if m == nil || c.list == nil {
		return
	}
	if fingerprint == "" {
		c.log.Warn("the list of an RTR cache's differences was not made: the sync has no data_fingerprint to match",
			"cache", cache, "reason", reason)
		return
	}
	if !m.inSession || m.fingerprint != fingerprint {
		if m.pendingList != "" {
			c.log.Warn("the list of an RTR cache's differences waiting for a sync was replaced by a later one",
				"cache", cache, "reason", m.pendingList, "data_fingerprint", m.pendingFingerprint)
		}
		m.pendingList, m.pendingFingerprint = reason, fingerprint
		return
	}
	if l := c.listLocked(m, reason); l != nil {
		c.list(l)
	}
}

// listPendingLocked makes the list m waits for, if any (ListAtSync), when
// m's data is the data it was asked for, and forgets it either way.
func (c *CrossCache) listPendingLocked(m *CrossCacheMember) {
	reason, want := m.pendingList, m.pendingFingerprint
	if reason == "" {
		return
	}
	m.pendingList, m.pendingFingerprint = "", ""
	if m.fingerprint != want {
		c.log.Warn("the list of an RTR cache's differences was not made: the cache's next sync holds other data",
			"cache", m.name, "reason", reason, "data_fingerprint", want, "synced_fingerprint", m.fingerprint)
		return
	}
	if c.list != nil {
		if l := c.listLocked(m, reason); l != nil {
			c.list(l)
		}
	}
}
