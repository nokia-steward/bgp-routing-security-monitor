package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/rtrtest"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/telemetry"
)

// divergenceDoc is a file of --divergence-dir.
type divergenceDoc struct {
	Metadata struct {
		Generated time.Time      `json:"generated"`
		Reason    string         `json:"reason"`
		Cache     string         `json:"cache"`
		Episode   int            `json:"episode"`
		StartedAt *time.Time     `json:"started_at"`
		Compared  []string       `json:"compared"`
		SettleNS  int64          `json:"settle_ns"`
		Counts    map[string]int `json:"counts"`
		Settling  map[string]int `json:"settling"`
		// DataFingerprint is the cache's data_fingerprint as of the list.
		DataFingerprint string `json:"data_fingerprint"`
		Total           int    `json:"total"`
		Truncated       bool   `json:"truncated"`
		Items           int    `json:"items"`
	} `json:"metadata"`
	Items []map[string]any `json:"items"`
}

// runCompareFiles is runCompare with --divergence-dir: it returns the run
// and a function that stops it, waits for the files and returns them by
// name.
func runCompareFiles(t *testing.T, srvs []*rtrtest.Server, detector *telemetry.Detector) (*compareRun, func() map[string]divergenceDoc) {
	t.Helper()
	return runCompareFilesCapped(t, srvs, detector, defaultDivergenceMaxItems)
}

// runCompareFilesCapped is runCompareFiles with --divergence-max-items.
func runCompareFilesCapped(t *testing.T, srvs []*rtrtest.Server, detector *telemetry.Detector, maxItems int) (*compareRun, func() map[string]divergenceDoc) {
	t.Helper()
	dir := t.TempDir()
	files, err := newDivergenceFiles(dir, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(files.close)
	r := runCompareWith(t, srvs, testSettle, detector, func(set *monitorSet) { set.cmp.OnList(files.accept, maxItems) })
	r.dir = dir
	return r, func() map[string]divergenceDoc {
		t.Helper()
		r.stop()
		files.close()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]divergenceDoc{}
		for _, e := range entries {
			raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			var doc divergenceDoc
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("%s is not JSON: %v\n%s", e.Name(), err, raw)
			}
			if doc.Metadata.Items != len(doc.Items) {
				t.Errorf("%s: metadata says %d items, the list has %d", e.Name(), doc.Metadata.Items, len(doc.Items))
			}
			md := doc.Metadata
			sum := 0
			for _, n := range md.Counts {
				sum += n
			}
			for _, n := range md.Settling {
				sum += n
			}
			if md.Total != sum || md.Truncated != (md.Items < md.Total) || md.Items > md.Total || md.DataFingerprint == "" {
				t.Errorf("%s: total %d truncated %v items %d, counts and settling %d, data_fingerprint %q",
					e.Name(), md.Total, md.Truncated, md.Items, sum, md.DataFingerprint)
			}
			if info, err := e.Info(); err != nil || info.Mode().Perm() != 0o644 {
				t.Errorf("%s: mode %v (%v), want 0644", e.Name(), info.Mode().Perm(), err)
			}
			out[e.Name()] = doc
		}
		return out
	}
}

// waitFile waits until a file of reason is in the --divergence-dir: its
// list was taken, so stopping the run cannot lose it.
func (r *compareRun) waitFile(t *testing.T, reason string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		entries, err := os.ReadDir(r.dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), "-"+reason+".json") {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no -%s.json file in %s within 5s", reason, r.dir)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// the file names of one reason
func named(files map[string]divergenceDoc, reason string) []string {
	var out []string
	for name := range files {
		if strings.HasSuffix(name, "-"+reason+".json") {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// A cache missing more VRPs than a divergence record has samples for: the
// record names the file that lists them all, and the file has every one of
// them, with a difference that had not settled yet marked as such.
func TestDivergenceFileWhenEpisodeOpens(t *testing.T) {
	s := newCaches(t, 2, 2, 2)
	a, b, c := s[0], s[1], s[2]
	setAll(s, baseVRPs, nil)
	r, stop := runCompareFiles(t, s, telemetry.NewDetector(telemetry.DefaultAnomalyConfig()))

	many := rtrtest.GenVRPs(5000, 30, 65002)
	r.advance(t, a, rtrtest.Delta{AnnounceVRPs: many})
	r.advance(t, b, rtrtest.Delta{AnnounceVRPs: many})
	outlast()
	// C's own sync opens its episode, and brings a VRP nobody else has.
	r.advance(t, c, rtrtest.Delta{AnnounceVRPs: rtrtest.GenVRPs(9000, 1, 65003)})
	divs := r.waitRecords(t, "divergence", 1)
	files := stop()

	dv := divs[0]
	name, _ := dv["items_file"].(string)
	if name == "" || name != filepath.Base(name) || !strings.HasSuffix(name, "-divergence.json") {
		t.Fatalf("items_file %q, want a file name ending in -divergence.json; record %v", name, dv)
	}
	if strings.ContainsAny(strings.TrimSuffix(name, ".json"), ":[]/") {
		t.Errorf("items_file %q has characters of the cache's address that do not belong in a file name", name)
	}
	doc, ok := files[name]
	if !ok {
		t.Fatalf("no file %s in the directory, which has %v", name, named(files, "divergence"))
	}
	if len(files) != 1 {
		t.Errorf("%d files, want the one of the episode", len(files))
	}

	md := doc.Metadata
	if md.Reason != "divergence" || md.Cache != c.Addr() || md.Episode != 1 || md.StartedAt == nil ||
		!slices.Equal(md.Compared, addrs(a, b, c)) || md.SettleNS != int64(testSettle) {
		t.Errorf("metadata %+v, want divergence at %s, episode 1, all three compared, settle %d", md, c.Addr(), testSettle)
	}
	if started, _ := dv["started_at"].(string); md.StartedAt != nil && md.StartedAt.Format(time.RFC3339Nano) != started {
		t.Errorf("started_at %v in the file, %s in the record", md.StartedAt, started)
	}
	if !reflect.DeepEqual(md.Counts, map[string]int{"vrp_missing": 30}) || !reflect.DeepEqual(md.Settling, map[string]int{"vrp_extra": 1}) {
		t.Errorf("counts %v settling %v, want 30 vrp_missing settled and 1 vrp_extra settling", md.Counts, md.Settling)
	}
	if !reflect.DeepEqual(counts(dv), map[string]float64{"vrp_missing": 30}) {
		t.Errorf("record counts %v, want vrp_missing 30", dv["counts"])
	}
	if len(doc.Items) != 31 {
		t.Fatalf("%d items, want 31", len(doc.Items))
	}

	// The record's samples are the first of the file's settled items, in
	// the sample format: the file adds first_seen and settled.
	samples := dv["samples"].([]any)
	if len(samples) != 20 {
		t.Fatalf("%d samples in the record, want 20", len(samples))
	}
	for i, it := range doc.Items[:30] {
		if it["kind"] != "vrp_missing" || it["settled"] != true || it["asn"] != 65002.0 ||
			!slices.Equal(strs(it["agree"]), addrs(c)) || !slices.Equal(strs(it["disagree"]), addrs(a, b)) {
			t.Fatalf("item %d: %v, want a settled vrp_missing of AS65002 at C against A and B", i, it)
		}
		if _, err := time.Parse(time.RFC3339Nano, it["first_seen"].(string)); err != nil {
			t.Fatalf("item %d: first_seen %v: %v", i, it["first_seen"], err)
		}
		if i < len(samples) {
			want := maps(it, "first_seen", "settled")
			if !reflect.DeepEqual(samples[i], any(want)) {
				t.Fatalf("sample %d of the record is %v, item %d of the file %v", i, samples[i], i, want)
			}
		}
	}
	if last := doc.Items[30]; last["kind"] != "vrp_extra" || last["settled"] != false || last["asn"] != 65003.0 {
		t.Errorf("last item %v, want the VRP only C has, as vrp_extra still settling", last)
	}
}

// maps returns a copy of m without the given keys.
func maps(m map[string]any, without ...string) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if !slices.Contains(without, k) {
			out[k] = v
		}
	}
	return out
}

// A list asked for on demand (SIGUSR1): one file for every compared cache,
// with what it disagrees on now, settled or not, and with no items for a
// cache that agrees with the others.
func TestDivergenceFileOnDemand(t *testing.T) {
	s := newCaches(t, 2, 2, 2)
	a, b, c := s[0], s[1], s[2]
	setAll(s, baseVRPs, []rtrtest.ASPASet{{Customer: 64500, Providers: []uint32{64501, 64502}}})
	r, stop := runCompareFiles(t, s, telemetry.NewDetector(telemetry.DefaultAnomalyConfig()))

	r.advance(t, c, rtrtest.Delta{AnnounceASPAs: []rtrtest.ASPASet{{Customer: 64500, Providers: []uint32{64501}}}})
	r.waitTracked(t, c, telemetry.DivergenceASPAMismatch, 1)
	if n := r.set.cmp.ListAll(telemetry.ListOnSignal); n != 3 {
		t.Fatalf("ListAll made %d lists, want one for each of the 3 caches", n)
	}
	files := stop()

	names := named(files, "signal")
	if len(names) != 3 || len(files) != 3 {
		t.Fatalf("files %v, want three -signal.json files and nothing else", files)
	}
	for _, name := range names {
		doc := files[name]
		md := doc.Metadata
		if md.Reason != "signal" || md.Episode != 0 || md.StartedAt != nil {
			t.Errorf("%s: metadata %+v, want reason signal and no episode", name, md)
		}
		if md.Cache != c.Addr() {
			if len(doc.Items) != 0 || len(md.Counts) != 0 || len(md.Settling) != 0 {
				t.Errorf("%s: %d items for a cache in the majority, want none", name, len(doc.Items))
			}
			continue
		}
		if len(doc.Items) != 1 || !reflect.DeepEqual(md.Settling, map[string]int{"aspa_mismatch": 1}) || len(md.Counts) != 0 {
			t.Fatalf("%s: items %v settling %v counts %v, want one aspa_mismatch still settling", name, doc.Items, md.Settling, md.Counts)
		}
		it := doc.Items[0]
		if it["kind"] != "aspa_mismatch" || it["customer_asn"] != 64500.0 || it["settled"] != false ||
			!reflect.DeepEqual(it["providers"], []any{64501.0}) || !reflect.DeepEqual(it["majority_providers"], []any{64501.0, 64502.0}) ||
			!slices.Equal(strs(it["agree"]), addrs(c)) || !slices.Equal(strs(it["disagree"]), addrs(a, b)) {
			t.Errorf("%s: item %v, want AS64500 with providers [64501] against the majority's [64501 64502]", name, it)
		}
	}
	if len(r.records(t, "divergence")) != 0 {
		t.Errorf("a divergence record for a difference that had not settled; NDJSON:\n%s", r.ndjson)
	}
}

// A cache that returns to data it served earlier: the file lists what it
// then disagrees with the others on, as of that sync, though none of it
// has settled and no divergence record exists yet.
func TestDivergenceFileOnDataRegressed(t *testing.T) {
	s := newCaches(t, 2, 2, 2)
	a, b, c := s[0], s[1], s[2]
	setAll(s, baseVRPs, nil)
	d := telemetry.NewDetector(telemetry.DefaultAnomalyConfig())
	d.Data().SetThreshold(300 * time.Millisecond)
	r, stop := runCompareFiles(t, s, d)

	time.Sleep(400 * time.Millisecond) // the first set is current for longer than the threshold
	// advance returns once a sync is recorded, which comes before the
	// comparison takes it in. B and C move first, and A falling short of
	// both shows the comparison holds their new set before A moves.
	r.advance(t, b, rtrtest.Delta{AnnounceVRPs: extraVRPs})
	r.advance(t, c, rtrtest.Delta{AnnounceVRPs: extraVRPs})
	r.waitTracked(t, a, telemetry.DivergenceVRPMissing, 5)
	r.advance(t, a, rtrtest.Delta{AnnounceVRPs: extraVRPs})
	r.advance(t, a, rtrtest.Delta{WithdrawVRPs: extraVRPs}) // A is back to the first set
	regs := r.waitRecords(t, "data_regressed", 1)
	if regs[0]["cache"] != a.Addr() {
		t.Fatalf("data_regressed %v, want one at %s", regs[0], a.Addr())
	}
	// The list waits for A's side of the comparison to hold that sync.
	deadline := time.Now().Add(5 * time.Second)
	for r.set.cmp.Tracked()[a.Addr()][telemetry.DivergenceVRPMissing] != 5 {
		if time.Now().After(deadline) {
			t.Fatalf("A: tracked %v, want 5 vrp_missing", r.set.cmp.Tracked()[a.Addr()])
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The data_regressed record is written before the list is asked for.
	r.waitFile(t, "data_regressed")
	files := stop()

	names := named(files, "data_regressed")
	if len(names) != 1 {
		t.Fatalf("files %v, want one -data_regressed.json", files)
	}
	doc := files[names[0]]
	md := doc.Metadata
	if md.Reason != "data_regressed" || md.Cache != a.Addr() || !slices.Equal(md.Compared, addrs(a, b, c)) {
		t.Errorf("metadata %+v, want data_regressed at %s", md, a.Addr())
	}
	if len(doc.Items) != 5 || !reflect.DeepEqual(md.Settling, map[string]int{"vrp_missing": 5}) || len(md.Counts) != 0 {
		t.Fatalf("items %d settling %v counts %v, want the 5 VRPs A no longer has, still settling", len(doc.Items), md.Settling, md.Counts)
	}
	for i, it := range doc.Items {
		if it["kind"] != "vrp_missing" || it["settled"] != false || it["asn"] != 65002.0 ||
			!slices.Equal(strs(it["agree"]), addrs(a)) || !slices.Equal(strs(it["disagree"]), addrs(b, c)) {
			t.Errorf("item %d: %v, want a vrp_missing of AS65002 at A against B and C, still settling", i, it)
		}
	}
}

// A file that cannot be written (the directory is gone) is logged and
// nothing more: the monitor goes on, and the record still names the file.
func TestDivergenceFileWriteFailureIsNotFatal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "lists")
	files, err := newDivergenceFiles(dir, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	s := newCaches(t, 2, 2)
	s[0].SetData(append(slices.Clone(baseVRPs), extraVRPs...), nil)
	s[1].SetData(baseVRPs, nil)
	r := runCompareWith(t, s, testSettle, telemetry.NewDetector(telemetry.DefaultAnomalyConfig()),
		func(set *monitorSet) { set.cmp.OnList(files.accept, defaultDivergenceMaxItems) })
	outlast()
	r.tick(t, s[0])
	r.waitRecords(t, "divergence", 2)
	r.stop()
	files.close()
	if name := files.accept(&telemetry.DivergenceList{Cache: "x:1", Reason: "signal"}); name != "" {
		t.Errorf("a list accepted after close, as %q", name)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the directory is back: %v", err)
	}
}

func TestDivergenceFileName(t *testing.T) {
	at := time.Date(2026, 11, 28, 17, 4, 5, 7_999_999, time.FixedZone("CET", 3600))
	for cache, want := range map[string]string{
		"rtr.example.net:3323": "rtr.example.net_3323-20261128T160405.007Z-divergence.json",
		"[2001:db8::1]:3323":   "_2001_db8__1__3323-20261128T160405.007Z-divergence.json",
		"../../etc/passwd:1":   ".._.._etc_passwd_1-20261128T160405.007Z-divergence.json",
	} {
		got := divergenceFileName(&telemetry.DivergenceList{Cache: cache, Reason: telemetry.ListOnDivergence, Generated: at})
		if got != want || got != filepath.Base(got) {
			t.Errorf("%s: %q, want %q", cache, got, want)
		}
	}
}

// --divergence-max-items: a file of a cache with more differences lists
// that many, taken from each kind in turn, and says how many there are in
// all; the counts are of all of them.
func TestDivergenceFileCapped(t *testing.T) {
	s := newCaches(t, 2, 2, 2)
	a, b, c := s[0], s[1], s[2]
	setAll(s, baseVRPs, nil)
	r, stop := runCompareFilesCapped(t, s, telemetry.NewDetector(telemetry.DefaultAnomalyConfig()), 10)

	many := rtrtest.GenVRPs(5000, 30, 65002)
	r.advance(t, a, rtrtest.Delta{AnnounceVRPs: many})
	r.advance(t, b, rtrtest.Delta{AnnounceVRPs: many})
	outlast()
	r.advance(t, c, rtrtest.Delta{AnnounceVRPs: rtrtest.GenVRPs(9000, 3, 65003)})
	divs := r.waitRecords(t, "divergence", 1)
	files := stop()

	doc, ok := files[divs[0]["items_file"].(string)]
	if !ok {
		t.Fatalf("no file %v among %v", divs[0]["items_file"], files)
	}
	md := doc.Metadata
	if md.Total != 33 || !md.Truncated || md.Items != 10 || len(doc.Items) != 10 {
		t.Fatalf("total %d truncated %v items %d (%d in the list), want 10 of 33", md.Total, md.Truncated, md.Items, len(doc.Items))
	}
	if !reflect.DeepEqual(md.Counts, map[string]int{"vrp_missing": 30}) || !reflect.DeepEqual(md.Settling, map[string]int{"vrp_extra": 3}) {
		t.Errorf("counts %v settling %v, want all 30 vrp_missing and 3 vrp_extra counted", md.Counts, md.Settling)
	}
	// In turn: missing, extra, missing, extra, missing, extra, then the
	// rest of the missing ones: 7 and 3, each kind in its order.
	var kinds []string
	for _, it := range doc.Items {
		kinds = append(kinds, it["kind"].(string))
	}
	want := []string{"vrp_missing", "vrp_missing", "vrp_missing", "vrp_missing", "vrp_missing", "vrp_missing", "vrp_missing",
		"vrp_extra", "vrp_extra", "vrp_extra"}
	if !slices.Equal(kinds, want) {
		t.Errorf("kinds %v, want %v", kinds, want)
	}
}

// A list that finds the queue full is dropped, with a warning, and has no
// file name for the record.
func TestDivergenceFileQueueFull(t *testing.T) {
	out := &lockedBuffer{}
	// no writer: the queue of one fills at the first list
	d := &divergenceFiles{dir: t.TempDir(), log: slog.New(slog.NewTextHandler(out, nil)),
		queue: make(chan divergenceJob, 1), done: make(chan struct{})}
	l := &telemetry.DivergenceList{Cache: "a:3323", Reason: telemetry.ListOnSignal, Generated: time.Now()}
	if name := d.accept(l); name == "" {
		t.Fatal("the first list was not queued")
	}
	if name := d.accept(l); name != "" {
		t.Errorf("a list queued as %q with the queue full", name)
	}
	if !strings.Contains(out.String(), "this one is dropped") {
		t.Errorf("no warning for the dropped list; log:\n%s", out.String())
	}
	if !d.signalBusy() {
		t.Error("a signal's list is queued, and signalBusy says no")
	}
}

// A file that cannot be put in its place leaves no temporary file behind.
func TestDivergenceFileTempRemoved(t *testing.T) {
	dir := t.TempDir()
	out := &lockedBuffer{}
	files, err := newDivergenceFiles(dir, 0, slog.New(slog.NewTextHandler(out, nil)))
	if err != nil {
		t.Fatal(err)
	}
	l := &telemetry.DivergenceList{Cache: "a:3323", Reason: telemetry.ListOnSignal, Generated: time.Now(),
		Counts: map[string]int{}, Settling: map[string]int{}}
	// a directory with something in it where the file goes: the rename fails
	target := filepath.Join(dir, divergenceFileName(l))
	if err := os.MkdirAll(filepath.Join(target, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if files.accept(l) == "" {
		t.Fatal("the list was not queued")
	}
	files.close()
	if !strings.Contains(out.String(), "could not write the list") {
		t.Errorf("no warning; log:\n%s", out.String())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("temporary file %s left behind", e.Name())
		}
	}
	if files.signalBusy() {
		t.Error("signalBusy after the signal's list was handled")
	}
}

// --divergence-max-items 0: no cap, the file of an episode lists every
// difference and is not truncated.
func TestDivergenceFileUncapped(t *testing.T) {
	s := newCaches(t, 2, 2, 2)
	a, b, c := s[0], s[1], s[2]
	setAll(s, baseVRPs, nil)
	r, stop := runCompareFilesCapped(t, s, telemetry.NewDetector(telemetry.DefaultAnomalyConfig()), 0)

	many := rtrtest.GenVRPs(5000, 30, 65002)
	r.advance(t, a, rtrtest.Delta{AnnounceVRPs: many})
	r.advance(t, b, rtrtest.Delta{AnnounceVRPs: many})
	outlast()
	r.advance(t, c, rtrtest.Delta{AnnounceVRPs: rtrtest.GenVRPs(9000, 1, 65003)})
	divs := r.waitRecords(t, "divergence", 1)
	files := stop()

	doc, ok := files[divs[0]["items_file"].(string)]
	if !ok {
		t.Fatalf("no file %v among %v", divs[0]["items_file"], files)
	}
	if md := doc.Metadata; md.Total != 31 || md.Truncated || md.Items != 31 || len(doc.Items) != 31 {
		t.Errorf("total %d truncated %v items %d (%d in the list), want all 31 and not truncated", md.Total, md.Truncated, md.Items, len(doc.Items))
	}
}

// divergenceFixture creates, in dir, a temporary file of the writer's (as
// os.CreateTemp names it), a list modified at mtime, and files that are not
// the monitor's: they must survive whatever it removes. It returns the
// paths of the temporary file and of the list.
func divergenceFixture(t *testing.T, dir string, at, mtime time.Time) (temp, list string) {
	t.Helper()
	name := divergenceFileName(&telemetry.DivergenceList{Cache: "rtr.example.net:3323", Reason: telemetry.ListOnDataRegressed, Generated: at})
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	list = filepath.Join(dir, name)
	if err := os.WriteFile(list, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(list, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	return f.Name(), list
}

// foreignFiles creates files and a directory that look old and, some of
// them, like the monitor's, but are not regular files it wrote.
func foreignFiles(t *testing.T, dir string, mtime time.Time) []string {
	t.Helper()
	var out []string
	for _, name := range []string{"notes.txt", ".hidden", "rtr.example.net_3323-20261128T160405.007Z-other.json"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	// a directory and a link with the names of a list and of a temporary file
	sub := filepath.Join(dir, "rtr.example.net_3323-20261128T160405.007Z-signal.json")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, ".rtr.example.net_3323-20261128T160405.007Z-signal.json.123")
	if err := os.Symlink(filepath.Join(dir, "notes.txt"), link); err != nil {
		t.Fatal(err)
	}
	out = append(out, sub, link)
	for _, p := range out {
		if err := os.Chtimes(p, mtime, mtime); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	return out
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// At startup the temporary files of an earlier run are removed, whatever
// --divergence-keep; the lists are kept without it. Nothing that is not the
// monitor's is touched.
func TestDivergenceFilesStartupRemovesTemps(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-72 * time.Hour)
	temp, list := divergenceFixture(t, dir, old, old)
	foreign := foreignFiles(t, dir, old)
	out := &lockedBuffer{}
	files, err := newDivergenceFiles(dir, 0, slog.New(slog.NewTextHandler(out, nil)))
	if err != nil {
		t.Fatal(err)
	}
	files.close()
	if exists(t, temp) {
		t.Errorf("temporary file %s left", temp)
	}
	if !exists(t, list) {
		t.Errorf("list %s removed without --divergence-keep", list)
	}
	for _, p := range foreign {
		if !exists(t, p) {
			t.Errorf("%s removed: not the monitor's", p)
		}
	}
	if !strings.Contains(out.String(), "removed the temporary files an earlier run left") {
		t.Errorf("no log line for the removed temporary file; log:\n%s", out.String())
	}
}

// --divergence-keep: at startup, and then every so often, the lists last
// modified longer ago than keep are removed, and the newer ones kept.
func TestDivergenceFilesKeep(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	_, old := divergenceFixture(t, dir, now.Add(-49*time.Hour), now.Add(-49*time.Hour))
	_, recent := divergenceFixture(t, dir, now.Add(-time.Hour), now.Add(-time.Hour))
	foreign := foreignFiles(t, dir, now.Add(-72*time.Hour))
	files, err := startDivergenceFiles(dir, 48*time.Hour, 10*time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer files.close()
	if exists(t, old) {
		t.Errorf("%s, older than --divergence-keep, kept at startup", old)
	}
	if !exists(t, recent) {
		t.Errorf("%s removed, newer than --divergence-keep", recent)
	}

	// A list that ages past keep while the monitor runs goes at the next look.
	_, aged := divergenceFixture(t, dir, now.Add(-2*time.Hour), now.Add(-2*time.Hour))
	if err := os.Chtimes(aged, now.Add(-50*time.Hour), now.Add(-50*time.Hour)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for exists(t, aged) {
		if time.Now().After(deadline) {
			t.Fatalf("%s, older than --divergence-keep, still there", aged)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !exists(t, recent) {
		t.Errorf("%s removed, newer than --divergence-keep", recent)
	}
	for _, p := range foreign {
		if !exists(t, p) {
			t.Errorf("%s removed: not the monitor's", p)
		}
	}
}

func TestDivergencePruneEvery(t *testing.T) {
	for keep, want := range map[time.Duration]time.Duration{
		time.Minute:      time.Minute,
		30 * time.Minute: 3 * time.Minute,
		24 * time.Hour:   time.Hour,
	} {
		if got := divergencePruneEvery(keep); got != want {
			t.Errorf("keep %v: every %v, want %v", keep, got, want)
		}
	}
}

// divergenceFilesSeries returns raven_rtr_divergence_files_total of cache
// by reason and result, as the default registry exports it.
func divergenceFilesSeries(t *testing.T, cache string) map[[2]string]float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[[2]string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "raven_rtr_divergence_files_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["cache"] == cache {
				out[[2]string{labels["reason"], labels["result"]}] = m.GetCounter().GetValue()
			}
		}
	}
	return out
}

// raven_rtr_divergence_files_total starts at 0 for every reason and result
// of a cache, and counts each list as written, failed or dropped.
func TestDivergenceFilesMetric(t *testing.T) {
	// a cache of its own for each run: the counters outlive the test (-count)
	cache := fmt.Sprintf("metric-%d.example.net:3323", time.Now().UnixNano())
	initDivergenceFileMetrics([]string{cache})
	if got := divergenceFilesSeries(t, cache); len(got) != 9 {
		t.Errorf("series %v, want 3 reasons x 3 results at 0", got)
	} else {
		for k, v := range got {
			if v != 0 {
				t.Errorf("%v at %v, want 0", k, v)
			}
		}
	}

	dir := t.TempDir()
	files, err := newDivergenceFiles(dir, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	list := func(reason string) *telemetry.DivergenceList {
		return &telemetry.DivergenceList{Cache: cache, Reason: reason, Generated: at,
			Counts: map[string]int{}, Settling: map[string]int{}}
	}
	if files.accept(list(telemetry.ListOnDivergence)) == "" {
		t.Fatal("the list was not queued")
	}
	// a directory with something in it where the file goes: the rename fails
	failing := list(telemetry.ListOnDataRegressed)
	if err := os.MkdirAll(filepath.Join(dir, divergenceFileName(failing), "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if files.accept(failing) == "" {
		t.Fatal("the list was not queued")
	}
	files.close()
	if files.accept(list(telemetry.ListOnSignal)) != "" {
		t.Fatal("a list accepted after close")
	}
	// the queue full: no writer, a queue of one
	d := &divergenceFiles{dir: t.TempDir(), log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		queue: make(chan divergenceJob, 1), done: make(chan struct{})}
	d.accept(list(telemetry.ListOnSignal))
	d.accept(list(telemetry.ListOnSignal))

	want := map[[2]string]float64{
		{telemetry.ListOnDivergence, divergenceWritten}:   1,
		{telemetry.ListOnDataRegressed, divergenceFailed}: 1,
		{telemetry.ListOnSignal, divergenceDropped}:       2, // after close, and on the full queue
	}
	for k, v := range divergenceFilesSeries(t, cache) {
		if v != want[k] {
			t.Errorf("%s %s: %v, want %v", k[0], k[1], v, want[k])
		}
	}
}

// The patterns of the files the monitor removes match the names it gives.
func TestDivergenceFilePatterns(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 11, 28, 17, 4, 5, 7_999_999, time.UTC)
	for _, cache := range []string{"rtr.example.net:3323", "[2001:db8::1]:3323", "../../etc/passwd:1"} {
		for _, reason := range divergenceReasons {
			name := divergenceFileName(&telemetry.DivergenceList{Cache: cache, Reason: reason, Generated: at})
			if !divergenceFilePattern.MatchString(name) || divergenceTempPattern.MatchString(name) {
				t.Errorf("%s: the list's pattern does not match it, or the temporary file's does", name)
			}
			f, err := os.CreateTemp(dir, "."+name+".*")
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
			temp := filepath.Base(f.Name())
			if !divergenceTempPattern.MatchString(temp) || divergenceFilePattern.MatchString(temp) {
				t.Errorf("%s: the temporary file's pattern does not match it, or the list's does", temp)
			}
		}
	}
}
