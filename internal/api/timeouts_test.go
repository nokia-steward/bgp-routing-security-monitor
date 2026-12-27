package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// socketBuffer is the socket buffer size the tests ask for on both ends, so
// that a client that stops reading blocks the server's writes after tens of
// kilobytes rather than the megabytes loopback autotuning allows. That holds
// on Linux. macOS keeps the server's send buffer to it, but grows the
// client's receive buffer whatever SO_RCVBUF says, up to
// net.inet.tcp.autorcvbufmax (4 MB by default): there the server writes
// some hundreds of kilobytes before a write blocks. A test that needs a
// write to stall sends more than that (stallRoute).
const socketBuffer = 8 << 10

// smallBufferListener gives each accepted connection a small send buffer.
type smallBufferListener struct{ net.Listener }

func (l smallBufferListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetWriteBuffer(socketBuffer) //nolint:errcheck
	}
	return c, err
}

// serveTest serves s as Serve does, with timeouts tm, on a loopback listener
// with small send buffers. It returns the address, and a channel that
// receives each time a handler returns or panics.
func serveTest(t *testing.T, s *Server, tm timeouts) (string, <-chan struct{}) {
	t.Helper()
	s.timeouts = tm
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := s.httpServer(ctx)
	exited := make(chan struct{}, 100)
	h := srv.Handler
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { exited <- struct{}{} }()
		h.ServeHTTP(w, r)
	})
	go srv.Serve(smallBufferListener{ln}) //nolint:errcheck
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})
	return ln.Addr().String(), exited
}

// rawGet sends GET path on a connection with receive buffer rcvbuf and
// reads the response's headers; the caller reads the body at its own pace.
//
// A receive buffer well below loopback's 64 KiB MSS makes the sender wait
// for TCP's persist timer between segments (silly window avoidance), so a
// client that is meant to keep reading needs one larger than that.
func rawGet(t *testing.T, addr, path string, rcvbuf int) (*http.Response, net.Conn) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.(*net.TCPConn).SetReadBuffer(rcvbuf) //nolint:errcheck
	c.SetDeadline(time.Now().Add(30 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: raven\r\n\r\n", path)
	resp, err := http.ReadResponse(bufio.NewReaderSize(c, 4096), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %s", path, resp.Status)
	}
	return resp, c
}

func waitExit(t *testing.T, exited <-chan struct{}, what string) time.Time {
	t.Helper()
	select {
	case <-exited:
		return time.Now()
	case <-time.After(15 * time.Second):
		t.Fatalf("%s: handler still running after 15s", what)
		return time.Time{}
	}
}

// A client that sends its request headers too slowly is disconnected after
// ReadHeaderTimeout; one that sends them at once is served.
func TestSlowRequestHeadersAreCutOff(t *testing.T) {
	tm := defaultTimeouts
	tm.readHeader = 200 * time.Millisecond
	addr, _ := serveTest(t, largeRoutesServer(t, 1), tm)

	// Start timing before the dial: the server's ReadHeaderTimeout starts at
	// accept, which can come before Dial returns.
	start := time.Now()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET /api/v1/status HTTP/1.1\r\nHost: raven\r\n") // no final CRLF
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err = io.ReadAll(c)
	elapsed := time.Since(start)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection still open after %v, want it closed after %v", elapsed, tm.readHeader)
	}
	if elapsed < tm.readHeader {
		t.Errorf("closed after %v, before ReadHeaderTimeout %v", elapsed, tm.readHeader)
	}

	resp, err := http.Get("http://" + addr + "/api/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("prompt client: %s", resp.Status)
	}
}

// A routes client that stops reading is dropped once a write has stalled
// for the stall timeout: the handler returns, and the client then reads an
// unexpected EOF, not a cleanly ended body.
func TestRoutesClientThatStopsReadingIsDropped(t *testing.T) {
	tm := defaultTimeouts
	tm.streamStall = 300 * time.Millisecond
	tm.responseWrite = tm.streamStall
	addr, exited := serveTest(t, largeRoutesServer(t, 5000), tm)

	resp, c := rawGet(t, addr, "/api/v1/routes", socketBuffer)
	if _, err := io.ReadFull(resp.Body, make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	stopped := time.Now()
	exit := waitExit(t, exited, "stalled client")
	if d := exit.Sub(stopped); d < tm.streamStall {
		t.Errorf("handler returned %v after the client stopped reading, before the %v stall timeout", d, tm.streamStall)
	}

	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := io.ReadAll(resp.Body)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("reading the rest of the dropped answer: %v, want unexpected EOF", err)
	}
}

// A client that reads a routes answer slowly but steadily gets all of it,
// though reading it takes several times the stall timeout and the
// non-streamed write timeout.
func TestRoutesSlowSteadyReaderIsNotCutOff(t *testing.T) {
	const n = 6000 // about 3 MB, several times what the socket buffers hold
	tm := defaultTimeouts
	tm.streamStall = 400 * time.Millisecond
	tm.responseWrite = tm.streamStall
	addr, _ := serveTest(t, largeRoutesServer(t, n), tm)

	// 32 KiB every 20ms, about 1.6 MB/s: each 32 KiB chunk of the answer
	// drains well inside the stall timeout, the whole answer in seconds.
	start := time.Now()
	resp, _ := rawGet(t, addr, "/api/v1/routes", 256<<10)
	var body []byte
	buf := make([]byte, 32<<10)
	for eof := false; !eof; {
		for k := 0; k < len(buf); {
			m, err := resp.Body.Read(buf[k:])
			body = append(body, buf[k:k+m]...)
			k += m
			if err == io.EOF {
				eof = true
				break
			}
			if err != nil {
				t.Fatalf("after %v and %d bytes: %v", time.Since(start), len(body), err)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if d := time.Since(start); d < 2*tm.streamStall {
		t.Fatalf("read the answer in %v, too fast to show that a %v stall timeout leaves a slow reader alone", d, tm.streamStall)
	}
	var routes []RouteResponse
	if err := json.Unmarshal(body, &routes); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(routes) != n {
		t.Errorf("got %d routes, want %d", len(routes), n)
	}
}

// A routes answer that fails after its first bytes went out ends in an
// unexpected EOF at the client, not in a well-formed body holding a
// truncated array. One that fails before any byte went out is a 500.
func TestRoutesFailureMidAnswerIsAnAbort(t *testing.T) {
	for _, tc := range []struct {
		name   string
		failAt int
	}{
		{"mid-answer", 500},
		{"first route", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := largeRoutesServer(t, 1000)
			calls := 0
			s.marshalRoute = func(v any, prefix, indent string) ([]byte, error) {
				if calls++; calls > tc.failAt {
					return nil, errors.New("injected")
				}
				return json.MarshalIndent(v, prefix, indent)
			}
			addr, _ := serveTest(t, s, defaultTimeouts)
			resp, err := http.Get("http://" + addr + "/api/v1/routes")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if tc.failAt == 0 {
				if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(string(body), "injected") {
					t.Errorf("got %s %q, want 500 naming the error", resp.Status, body)
				}
				return
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %s", resp.Status)
			}
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("read %d bytes, error %v; want unexpected EOF", len(body), err)
			}
			if !strings.HasPrefix(string(body), "[\n  {") {
				t.Errorf("body starts %.20q, want the start of the array", body)
			}
		})
	}
}

func watchRoute(i int) *types.Route {
	return &types.Route{PeerAddr: netip.MustParseAddr("192.0.2.1"),
		Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24), ASPath: []uint32{64500, 64501}}
}

// stallPathLen is the length of stallRoute's AS path.
const stallPathLen = 2000

// stallRoute is watchRoute with an AS path of stallPathLen ASNs, for a test
// that needs a watcher's writes to stall: watchBuffer/2 of its events are
// about 11 MB, more than loopback holds for a client that stops reading on
// Linux or macOS (see socketBuffer). Those of watchRoute are about 200 KB,
// which macOS holds: no write stalls, and the watcher is never dropped.
func stallRoute(i int) *types.Route {
	r := watchRoute(i)
	r.ASPath = make([]uint32, stallPathLen)
	for j := range r.ASPath {
		r.ASPath[j] = 4200000000 + uint32(j)
	}
	return r
}

func watchers(s *Server) int {
	s.watchMu.RLock()
	defer s.watchMu.RUnlock()
	return len(s.watchSubs)
}

// A watcher that stops reading is dropped after the stall timeout:
// unsubscribed, its handler gone, its connection closed. Dropping it does
// not count in raven_watch_events_dropped_total: here its buffer never
// overflows, so the counter does not move at all.
func TestWatchSubscriberThatStopsReadingIsDropped(t *testing.T) {
	s := NewServer(routetable.New(), nil, store.NewVRPStore(), slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	tm := defaultTimeouts
	tm.streamStall = 300 * time.Millisecond
	addr, exited := serveTest(t, s, tm)

	resp, c := rawGet(t, addr, "/api/v1/watch", socketBuffer)
	if watchers(s) != 1 {
		t.Fatalf("%d watchers, want 1", watchers(s))
	}
	before := droppedTotal(t)
	// Far more than the socket buffers hold, far fewer than the watcher's
	// buffer holds.
	const events = watchBuffer / 2
	for i := range events {
		s.NotifyRouteFrom(stallRoute(i), "bmp")
	}
	waitExit(t, exited, "stalled watcher")
	if watchers(s) != 0 {
		t.Errorf("%d watchers after the stalled one was dropped, want 0", watchers(s))
	}
	if d := droppedTotal(t) - before; d != 0 {
		t.Errorf("dropped-events counter rose by %v, want 0: no event overflowed the buffer", d)
	}

	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.Copy(io.Discard, resp.Body); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("dropped watcher's connection still open")
	}
}

// A watcher that keeps reading is never dropped: not after idling past the
// stall timeout, nor while events flow for several times that long.
func TestWatchActiveSubscriberIsNotDropped(t *testing.T) {
	s := NewServer(routetable.New(), nil, store.NewVRPStore(), slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	tm := defaultTimeouts
	tm.streamStall = 200 * time.Millisecond
	addr, _ := serveTest(t, s, tm)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/api/v1/watch", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got := make(chan string, 1000)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if line, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				var rr RouteResponse
				if json.Unmarshal([]byte(line), &rr) == nil {
					got <- rr.Prefix
				}
			}
		}
		close(got)
	}()
	expect := func(i int) {
		t.Helper()
		select {
		case p, ok := <-got:
			if want := watchRoute(i).Prefix.String(); !ok || p != want {
				t.Fatalf("event %d: got %q (open %v), want %s", i, p, ok, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("event %d not delivered", i)
		}
	}

	s.NotifyRouteFrom(watchRoute(0), "bmp")
	expect(0)
	time.Sleep(3 * tm.streamStall) // the last write's deadline is long past
	s.NotifyRouteFrom(watchRoute(1), "bmp")
	expect(1)
	for i := 2; i < 100; i++ { // about 5 stall timeouts
		s.NotifyRouteFrom(watchRoute(i), "bmp")
		expect(i)
		time.Sleep(10 * time.Millisecond)
	}
	if watchers(s) != 1 {
		t.Errorf("%d watchers, want the active one", watchers(s))
	}
}

// A non-streamed answer has the write timeout from its first byte: a
// handler may compute for longer than that before writing, and a client
// that stops reading its answer is dropped once the timeout has passed.
func TestNonStreamedAnswerWriteDeadline(t *testing.T) {
	s := largeRoutesServer(t, 1)
	tm := defaultTimeouts
	tm.responseWrite = 300 * time.Millisecond
	big := strings.Repeat("x", 4<<20)
	writeErr := make(chan error, 1)
	s.Mux().HandleFunc("/test/slow-to-compute", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * tm.responseWrite)
		writeJSON(w, "done")
	})
	s.Mux().HandleFunc("/test/big", func(w http.ResponseWriter, r *http.Request) {
		_, err := io.WriteString(w, big)
		writeErr <- err
	})
	addr, exited := serveTest(t, s, tm)

	resp, err := http.Get("http://" + addr + "/test/slow-to-compute")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "done") {
		t.Errorf("slow-to-compute answer: %s %q %v", resp.Status, body, err)
	}
	<-exited

	rawGet(t, addr, "/test/big", socketBuffer) // and stop reading
	stopped := time.Now()
	exit := waitExit(t, exited, "stalled client of a non-streamed answer")
	if err := <-writeErr; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("write to the stalled client: %v, want the deadline", err)
	}
	if d := exit.Sub(stopped); d > 10*tm.responseWrite {
		t.Errorf("dropped after %v, want about %v", d, tm.responseWrite)
	}
}
