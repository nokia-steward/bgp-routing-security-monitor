package api

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
)

// #87: opt-in watch heartbeats carrying the watcher's drop count, and the
// raven_watch_subscribers gauge.

func newWatchTestServer() *Server {
	return NewServer(routetable.New(), nil, store.NewVRPStore(), slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
}

// heartbeatTimeouts are the default timeouts with heartbeats allowed every
// second, so that tests need not wait 5.
func heartbeatTimeouts() timeouts {
	tm := defaultTimeouts
	tm.heartbeatMin = time.Second
	return tm
}

func subscribersGauge(t *testing.T) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range families {
		if mf.GetName() == "raven_watch_subscribers" {
			return mf.GetMetric()[0].GetGauge().GetValue()
		}
	}
	t.Fatal("raven_watch_subscribers not registered")
	return 0
}

// frame is one SSE frame of a watch stream.
type frame struct {
	event, data string
}

// readFrames sends each frame of body on the returned channel, closing it
// when the stream ends.
func readFrames(body io.Reader) <-chan frame {
	out := make(chan frame, 10_000)
	go func() {
		defer close(out)
		sc := bufio.NewScanner(body)
		var f frame
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				out <- f
				f = frame{}
			case strings.HasPrefix(line, "event: "):
				f.event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				f.data = strings.TrimPrefix(line, "data: ")
			}
		}
	}()
	return out
}

func parseHeartbeat(t *testing.T, f frame) watchHeartbeat {
	t.Helper()
	var hb watchHeartbeat
	if err := json.Unmarshal([]byte(f.data), &hb); err != nil {
		t.Fatalf("heartbeat data %q: %v", f.data, err)
	}
	if !strings.Contains(f.data, `"sent_at":"`) || !strings.Contains(f.data, `"dropped_events":`) {
		t.Fatalf("heartbeat data %q, want sent_at and dropped_events", f.data)
	}
	return hb
}

func getWatch(t *testing.T, addr, query string) *http.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/api/v1/watch"+query, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/watch%s: %s", query, resp.Status)
	}
	return resp
}

// ?heartbeat= is whole seconds: missing or 0 is none, others are held to
// the bounds, and anything else is refused.
func TestHeartbeatInterval(t *testing.T) {
	for _, c := range []struct {
		in   string
		want time.Duration
	}{
		{"", 0}, {"0", 0}, {"1", 5 * time.Second}, {"5", 5 * time.Second}, {"60", time.Minute},
		{"300", 300 * time.Second}, {"301", 300 * time.Second}, {"99999999999999999999", 300 * time.Second},
	} {
		got, err := heartbeatInterval(c.in, heartbeatMin, heartbeatMax)
		if err != nil || got != c.want {
			t.Errorf("heartbeat=%q: %v, %v; want %v", c.in, got, err, c.want)
		}
	}
	for _, in := range []string{"abc", "-1", "1.5", "15s", " 5"} {
		if _, err := heartbeatInterval(in, heartbeatMin, heartbeatMax); err == nil {
			t.Errorf("heartbeat=%q accepted, want an error", in)
		}
	}

	addr, _ := serveTest(t, newWatchTestServer(), defaultTimeouts)
	resp, err := http.Get("http://" + addr + "/api/v1/watch?heartbeat=soon")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "invalid heartbeat") {
		t.Errorf("heartbeat=soon: %s %q, want 400 invalid heartbeat", resp.Status, body)
	}
}

// Heartbeats come at the interval asked for, whether or not events flow,
// interleaved with the events, which are all delivered; the response
// header gives the interval.
func TestWatchHeartbeatsArriveAtInterval(t *testing.T) {
	s := newWatchTestServer()
	addr, _ := serveTest(t, s, heartbeatTimeouts())
	start := time.Now()
	resp := getWatch(t, addr, "?heartbeat=1")
	if h := resp.Header.Get(HeartbeatIntervalHeader); h != "1" {
		t.Errorf("%s header %q, want 1", HeartbeatIntervalHeader, h)
	}
	frames := readFrames(resp.Body)

	var sent []time.Time
	events := 0
	for len(sent) < 4 {
		if len(sent) == 1 && events == 0 {
			s.NotifyRouteFrom(watchRoute(0), "bmp")
			s.NotifyRouteFrom(watchRoute(1), "bmp")
		}
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatal("stream ended")
			}
			switch f.event {
			case "heartbeat":
				hb := parseHeartbeat(t, f)
				if hb.DroppedEvents != 0 {
					t.Errorf("heartbeat dropped_events %d, want 0", hb.DroppedEvents)
				}
				sent = append(sent, hb.SentAt)
			case "":
				events++
			default:
				t.Fatalf("frame with event %q", f.event)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%d heartbeats in 10s, want 4", len(sent))
		}
	}
	if events != 2 {
		t.Errorf("%d events between the heartbeats, want 2", events)
	}
	if d := sent[0].Sub(start); d < 800*time.Millisecond || d > 2*time.Second {
		t.Errorf("first heartbeat %v after connecting, want about 1s", d)
	}
	for i := 1; i < len(sent); i++ {
		if d := sent[i].Sub(sent[i-1]); d < 800*time.Millisecond || d > 1200*time.Millisecond {
			t.Errorf("heartbeat %d sent %v after the one before, want about 1s", i, d)
		}
	}
}

// A slow watcher's drops, over two overflow episodes, reach it in its
// heartbeats as one count since its stream started, while the episode
// count the caught-up log uses starts again; a fast watcher on the same
// server loses nothing.
func TestWatchHeartbeatCarriesCumulativeDropCount(t *testing.T) {
	s := newWatchTestServer()
	addr, _ := serveTest(t, s, heartbeatTimeouts())

	fastResp := getWatch(t, addr, "")
	fast := readFrames(fastResp.Body)
	// The slow watcher is read only in drain, here in the test goroutine:
	// between drains nothing reads it. Its receive buffer is above
	// loopback's MSS so that a drain is not slowed by TCP's persist timer.
	slowResp, slowConn := rawGet(t, addr, "/api/v1/watch?heartbeat=1", 128<<10)
	slow := bufio.NewScanner(slowResp.Body)
	if watchers(s) != 2 {
		t.Fatalf("%d watchers, want 2", watchers(s))
	}
	before := droppedTotal(t)

	next := 0
	notify := func(n int) {
		t.Helper()
		for range n {
			s.NotifyRouteFrom(watchRoute(next), "bmp")
			select { // the fast watcher gets every event
			case f := <-fast:
				var rr RouteResponse
				if f.event != "" || json.Unmarshal([]byte(f.data), &rr) != nil || rr.Prefix != watchRoute(next).Prefix.String() {
					t.Fatalf("fast watcher: frame %+v, want event %d", f, next)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("fast watcher did not get event %d", next)
			}
			next++
		}
	}
	// drain reads the slow watcher's stream until a heartbeat reports
	// want drops.
	drain := func(want uint64) {
		t.Helper()
		slowConn.SetReadDeadline(time.Now().Add(15 * time.Second))
		var f frame
		for slow.Scan() {
			line := slow.Text()
			switch {
			case line == "":
				if f.event == "heartbeat" && parseHeartbeat(t, f).DroppedEvents == want {
					return
				}
				f = frame{}
			case strings.HasPrefix(line, "event: "):
				f.event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				f.data = strings.TrimPrefix(line, "data: ")
			}
		}
		t.Fatalf("no heartbeat with dropped_events %d: %v", want, slow.Err())
	}
	slowWatcher := func() *watcher {
		s.watchMu.RLock()
		defer s.watchMu.RUnlock()
		for _, w := range s.watchSubs {
			if w.droppedTotal.Load() > 0 {
				return w
			}
		}
		t.Fatal("no watcher has dropped events")
		return nil
	}

	// Episode 1: nothing reads the slow watcher, so its handler blocks on
	// the socket once the socket buffers are full, and its
	// buffer overflows.
	notify(2 * watchBuffer)
	d1 := uint64(droppedTotal(t) - before)
	if d1 == 0 {
		t.Fatal("no events dropped in the first episode")
	}
	drain(d1)
	// Caught up: the next event that fits ends the episode. The heartbeat
	// drain stopped at can come before the handler has taken any event
	// from its full buffer, so events go one at a time until one fits, as
	// the global counter not moving shows. Any dropped on the way are still
	// episode 1's, so d1 counts them too.
	for extra := 0; ; extra++ {
		if extra > 2*watchBuffer {
			t.Fatalf("no event fitted in %d events after draining episode 1", extra)
		}
		n := droppedTotal(t)
		notify(1)
		if droppedTotal(t) == n {
			break
		}
	}
	d1 = uint64(droppedTotal(t) - before)
	if w := slowWatcher(); w.overflowing.Load() || w.dropped.Load() != 0 {
		t.Fatalf("after catching up: overflowing %v, episode count %d; want false, 0", w.overflowing.Load(), w.dropped.Load())
	}

	// Episode 2. Nothing reads the slow watcher, but its handler still gets
	// a few more bytes into the socket now and then, and so takes a few
	// events from its full buffer. The next event fits, which ends the
	// overflow episode and resets the episode count, and the drops after it
	// start a new one. If the last events all fit, the count is 0 (#121).
	// So episode 2 goes on until an event is dropped, as the global counter
	// shows. After that drop no event has fitted, so the episode count
	// includes it.
	notify(2 * watchBuffer)
	for extra := 0; ; extra++ {
		if extra > 2*watchBuffer {
			t.Fatalf("no event dropped in %d events after episode 2", extra)
		}
		n := droppedTotal(t)
		notify(1)
		if droppedTotal(t) > n {
			break
		}
	}
	total := uint64(droppedTotal(t) - before)
	if total <= d1 {
		t.Fatalf("no events dropped in the second episode (total %d after %d)", total, d1)
	}
	w := slowWatcher()
	if got := w.droppedTotal.Load(); got != total {
		t.Errorf("slow watcher's count %d, want %d: every drop is its", got, total)
	}
	// The episode count started again after episode 1 (and may have again
	// within episode 2, when the handler briefly caught up).
	if got := w.dropped.Load(); got == 0 || got > total-d1 {
		t.Errorf("slow watcher's episode count %d, want 1..%d: only episode 2's drops", got, total-d1)
	}
	drain(total)
}

// A watch without ?heartbeat= (an old client), or with heartbeat=0, gets
// the stream byte for byte as before: no header, no heartbeat frames,
// only its events.
func TestWatchWithoutHeartbeatIsUnchanged(t *testing.T) {
	for _, query := range []string{"", "?heartbeat=0"} {
		t.Run("query="+query, func(t *testing.T) {
			s := newWatchTestServer()
			addr, _ := serveTest(t, s, heartbeatTimeouts())
			resp := getWatch(t, addr, query)
			if h, ok := resp.Header[HeartbeatIntervalHeader]; ok {
				t.Errorf("%s header %q on a watch without heartbeats", HeartbeatIntervalHeader, h)
			}
			got := make(chan []byte, 1)
			go func() {
				b, _ := io.ReadAll(resp.Body)
				got <- b
			}()
			var want strings.Builder
			for i := range 2 {
				r := watchRoute(i)
				s.NotifyRouteFrom(r, "bmp")
				rr := s.routeResponse(r, s.routerName(r.Router))
				rr.Source = "bmp"
				data, _ := json.Marshal(rr)
				want.WriteString("data: " + string(data) + "\n\n")
			}
			time.Sleep(2500 * time.Millisecond) // two heartbeat intervals, had it asked
			resp.Body.Close()
			if b := <-got; string(b) != want.String() {
				t.Errorf("stream:\n%q\nwant:\n%q", b, want.String())
			}
		})
	}
}

// raven_watch_subscribers counts open streams, and returns to 0 when a
// watcher hangs up and when a stalled one is disconnected.
func TestWatchSubscribersGauge(t *testing.T) {
	if g := subscribersGauge(t); g != 0 {
		t.Fatalf("raven_watch_subscribers %v before the test, want 0", g)
	}
	s := newWatchTestServer()
	tm := heartbeatTimeouts()
	tm.streamStall = 300 * time.Millisecond
	addr, exited := serveTest(t, s, tm)

	// Normal close.
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/api/v1/watch?heartbeat=1", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if g := subscribersGauge(t); g != 1 {
		t.Errorf("raven_watch_subscribers %v with one watcher, want 1", g)
	}
	cancel()
	resp.Body.Close()
	waitExit(t, exited, "closed watcher")
	if g := subscribersGauge(t); g != 0 {
		t.Errorf("raven_watch_subscribers %v after the watcher hung up, want 0", g)
	}

	// Stall disconnect.
	rawGet(t, addr, "/api/v1/watch", socketBuffer)
	if g := subscribersGauge(t); g != 1 {
		t.Errorf("raven_watch_subscribers %v with one watcher, want 1", g)
	}
	for i := range watchBuffer / 2 {
		s.NotifyRouteFrom(stallRoute(i), "bmp")
	}
	waitExit(t, exited, "stalled watcher")
	if g := subscribersGauge(t); g != 0 {
		t.Errorf("raven_watch_subscribers %v after the stalled watcher was dropped, want 0", g)
	}
}
