package cli

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/api"
)

// #87: raven watch asks for heartbeats, reports the daemon's drops, and
// treats a silent stream as dead.

const testEvent = `data: {"prefix":"1.1.1.0/24","peer":"192.0.2.1","origin_asn":13335,"posture":"secured"}` + "\n\n"

func heartbeatFrame(dropped uint64) string {
	return fmt.Sprintf("event: heartbeat\ndata: {\"sent_at\":%q,\"dropped_events\":%d}\n\n",
		time.Now().UTC().Format(time.RFC3339Nano), dropped)
}

// scriptedWatch is a fake daemon: connect n (from 0) gets the header, if
// any, then script(n)'s frames, then stays open and silent until the
// client hangs up (hold) or ends the stream. With hold, the first ends
// connects still end the stream after their frames, so a test can script
// exactly ends reconnects and then have the last connect stay open.
type scriptedWatch struct {
	header string // the heartbeat interval header; "" for none
	script func(n int) []string
	hold   bool
	ends   int

	mu      sync.Mutex
	queries []string
}

func (sw *scriptedWatch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sw.mu.Lock()
	n := len(sw.queries)
	sw.queries = append(sw.queries, r.URL.RawQuery)
	sw.mu.Unlock()
	if sw.header != "" {
		w.Header().Set(api.HeartbeatIntervalHeader, sw.header)
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.(http.Flusher).Flush()
	for _, f := range sw.script(n) {
		io.WriteString(w, f)
		w.(http.Flusher).Flush()
	}
	if sw.hold && n >= sw.ends {
		<-r.Context().Done()
	}
}

func (sw *scriptedWatch) connects() int {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return len(sw.queries)
}

func startScripted(t *testing.T, sw *scriptedWatch) string {
	t.Helper()
	srv := httptest.NewServer(sw)
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	return strings.TrimPrefix(srv.URL, "http://")
}

func fastBackoff(t *testing.T) {
	old := watchBackoff
	watchBackoff.least, watchBackoff.most = 10*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { watchBackoff = old })
}

// A stream that falls silent, heartbeats included, for three of the
// intervals its header gives is presumed dead: without --once, closed and
// reconnected through the usual path, which says the gap was not
// replayed; with --once, an error.
func TestWatchSilentStreamIsPresumedDead(t *testing.T) {
	fastBackoff(t)
	sw := &scriptedWatch{header: "1", hold: true, script: func(int) []string {
		return []string{testEvent, heartbeatFrame(0)}
	}}
	addr := startScripted(t, sw)

	start := time.Now()
	w := startWatch(t, addr, "--heartbeat", "1s")
	w.stderrHas(t, "no data from server for 3s; stream presumed dead; reconnecting")
	if d := time.Since(start); d < 3*time.Second {
		t.Errorf("presumed dead after %v, before 3 silent seconds", d)
	}
	w.stderrHas(t, "reconnected to "+addr)
	w.stderrHas(t, "events during the gap were not replayed")
	if n := sw.connects(); n < 2 {
		t.Errorf("%d connects, want a reconnect", n)
	}
	w.cancel()
	if err := w.wait(t, 2*time.Second); err != nil {
		t.Errorf("watch: %v, want nil on cancel", err)
	}
	if !strings.Contains(w.stdout.String(), "1.1.1.0/24") {
		t.Errorf("stdout %q, want the event", w.stdout.String())
	}
	eventsOnly(t, w.stdout.String())

	w = startWatch(t, addr, "--heartbeat", "1s", "--once")
	err := w.wait(t, 10*time.Second)
	if err == nil || err.Error() != "raven watch: no data from server for 3s; stream presumed dead" {
		t.Errorf("--once, silent stream: %v, want the presumed-dead error", err)
	}
	if strings.Contains(w.stderr.String(), "reconnect") {
		t.Errorf("--once reconnected:\n%s", w.stderr.String())
	}
}

// A daemon that sends no heartbeat header (one too old to send heartbeats)
// is never timed out, however long its stream is quiet.
func TestWatchWithoutHeartbeatHeaderIsNotTimedOut(t *testing.T) {
	sw := &scriptedWatch{hold: true, script: func(int) []string { return []string{testEvent} }}
	addr := startScripted(t, sw)
	w := startWatch(t, addr, "--heartbeat", "1s", "--once")
	w.stderrHas(t, "watching for route events")
	select {
	case err := <-w.done:
		t.Fatalf("watch exited on a quiet stream from a daemon without heartbeats: %v", err)
	case <-time.After(4 * time.Second): // past 3 intervals of the 1s asked for
	}
	if s := w.stderr.String(); strings.Contains(s, "presumed dead") {
		t.Errorf("stderr:\n%s", s)
	}
}

// Heartbeats are not printed; each rise in their drop count is reported
// once on stderr, by how much it rose. The count starts again from 0 on
// each connection.
//
// The first connect ends after its frames and the second stays open, so
// there is exactly one reconnect however slowly the test is scheduled.
func TestWatchReportsServerDrops(t *testing.T) {
	fastBackoff(t)
	sw := &scriptedWatch{header: "60", hold: true, ends: 1, script: func(n int) []string {
		if n == 0 {
			return []string{heartbeatFrame(0), testEvent, heartbeatFrame(3), heartbeatFrame(3), testEvent, heartbeatFrame(10)}
		}
		return []string{heartbeatFrame(2), testEvent}
	}}
	addr := startScripted(t, sw)
	w := startWatch(t, addr)
	// The second connect's event comes after its heartbeat, so once it is
	// on stdout every drop line either connect will cause has been written.
	waitFor(t, "both connections' events", func() bool { return countLines(w.stdout.String(), "1.1.1.0/24") >= 3 })
	w.cancel()
	if err := w.wait(t, 2*time.Second); err != nil {
		t.Errorf("watch: %v, want nil on cancel", err)
	}

	if n := sw.connects(); n != 2 {
		t.Errorf("%d connects, want 2 (one reconnect)", n)
	}
	stderr := w.stderr.String()
	if countLines(stderr, "stream ended") != 1 || countLines(stderr, "reconnected to "+addr) != 1 {
		t.Errorf("stderr, want one stream ended and one reconnected line:\n%s", stderr)
	}
	if n := countLines(w.stdout.String(), "1.1.1.0/24"); n != 3 {
		t.Errorf("%d events on stdout, want 3:\n%s", n, w.stdout.String())
	}
	var drops []string
	for _, l := range strings.Split(stderr, "\n") {
		if strings.Contains(l, "dropped") {
			drops = append(drops, l)
		}
	}
	want := []string{
		"raven watch: 3 events dropped by the server (subscriber too slow)",
		"raven watch: 7 events dropped by the server (subscriber too slow)",
		"raven watch: 2 events dropped by the server (subscriber too slow)",
	}
	if strings.Join(drops, "\n") != strings.Join(want, "\n") {
		t.Errorf("drop lines:\n%s\nwant:\n%s\nstderr:\n%s", strings.Join(drops, "\n"), strings.Join(want, "\n"), stderr)
	}
	eventsOnly(t, w.stdout.String())
	if strings.Contains(w.stdout.String(), "heartbeat") || strings.Contains(w.stdout.String(), "sent_at") {
		t.Errorf("a heartbeat on stdout:\n%s", w.stdout.String())
	}
}

// --heartbeat sends whole seconds, rounded up; 0 sends nothing (an
// old-style watch); a negative one is refused.
func TestWatchHeartbeatFlag(t *testing.T) {
	for _, c := range []struct{ flag, query string }{
		{"", "heartbeat=15"},
		{"--heartbeat=500ms", "heartbeat=1"},
		{"--heartbeat=1m", "heartbeat=60"},
		{"--heartbeat=0", ""},
	} {
		sw := &scriptedWatch{script: func(int) []string { return nil }}
		addr := startScripted(t, sw)
		args := []string{"--once"}
		if c.flag != "" {
			args = append(args, c.flag)
		}
		w := startWatch(t, addr, args...)
		w.wait(t, 5*time.Second)
		sw.mu.Lock()
		if len(sw.queries) != 1 || sw.queries[0] != c.query {
			t.Errorf("%q: queries %q, want [%q]", c.flag, sw.queries, c.query)
		}
		sw.mu.Unlock()
	}
	w := startWatch(t, "127.0.0.1:1", "--heartbeat=-1s")
	if err := w.wait(t, 5*time.Second); err == nil || !strings.Contains(err.Error(), "invalid --heartbeat") {
		t.Errorf("--heartbeat=-1s: %v, want refused", err)
	}
}
