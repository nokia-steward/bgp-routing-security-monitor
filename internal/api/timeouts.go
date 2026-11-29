package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// The API server's timeouts. None of them is configurable: the API serves
// the CLI, by default on loopback, and these bound misbehaving clients with
// a wide margin over what a working one needs.
const (
	// readHeaderTimeout is how long a client has to send its request
	// headers once it has connected. The CLI sends them in one write, so a
	// client that takes longer is stuck or hostile; 10s still leaves room
	// for a slow SSH tunnel.
	readHeaderTimeout = 10 * time.Second

	// idleTimeout closes a keep-alive connection that has been idle this
	// long between requests. The CLI makes one request or a few in a row,
	// so a connection idle for 2 minutes is not about to be reused.
	idleTimeout = 2 * time.Minute

	// streamStallTimeout is how long one write of a streamed answer
	// (/api/v1/routes, /api/v1/watch) may block on a client that does not
	// read. The deadline is moved forward before each write, so a client
	// that keeps reading is never cut off however long the answer takes,
	// while one that stops reading is dropped 5 minutes after the socket
	// buffers fill. 5 minutes lets `raven routes --format json | less`
	// sit idle in the pager while someone reads. Until it is dropped, the
	// stalled answer holds the routes it lists (and, after a revalidation,
	// their old copies) in memory.
	streamStallTimeout = 5 * time.Minute

	// responseWriteTimeout bounds writing a non-streamed answer (status,
	// peers, what-if, audit, Flowspec), counted from its first byte so
	// that the time a handler spends computing it does not count. The
	// largest of these answers is a few megabytes.
	responseWriteTimeout = time.Minute

	// heartbeatMin and heartbeatMax bound the interval a watch client may
	// ask heartbeats at (?heartbeat=): often enough to tell a dead stream
	// within minutes, rarely enough that many watchers cost nothing.
	heartbeatMin = 5 * time.Second
	heartbeatMax = 300 * time.Second
)

// timeouts are the server's timeouts: the constants above, shortened by
// tests.
type timeouts struct {
	readHeader, idle, streamStall, responseWrite time.Duration
	heartbeatMin, heartbeatMax                   time.Duration
}

var defaultTimeouts = timeouts{
	readHeader:    readHeaderTimeout,
	idle:          idleTimeout,
	streamStall:   streamStallTimeout,
	responseWrite: responseWriteTimeout,
	heartbeatMin:  heartbeatMin,
	heartbeatMax:  heartbeatMax,
}

// httpServer is the http.Server that Serve runs. It sets no WriteTimeout,
// which would cut off a long /api/v1/routes answer and every /api/v1/watch
// stream; handler bounds writes per response instead.
func (s *Server) httpServer(ctx context.Context) *http.Server {
	return &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: s.timeouts.readHeader,
		IdleTimeout:       s.timeouts.idle,
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
	}
}

// handler is the mux with a write deadline on every response: see
// deadlineResponse.
func (s *Server) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mux.ServeHTTP(newDeadlineResponse(w, s.timeouts.responseWrite), r)
	})
}

// deadlineResponse gives a response the write deadline timeout, counted
// from its first byte. The deadline is also set when the request arrives,
// for a response that writes nothing itself (net/http then writes its
// headers): without a server WriteTimeout, net/http leaves the connection's
// deadline from the previous request in place, possibly in the past.
//
// A streaming handler sets its own deadlines through
// http.ResponseController; from its first SetWriteDeadline on,
// deadlineResponse leaves the deadline alone.
type deadlineResponse struct {
	http.ResponseWriter
	rc       *http.ResponseController
	timeout  time.Duration
	started  bool // the first byte (or the headers) has been written
	streamed bool // the handler sets its own deadlines
}

func newDeadlineResponse(w http.ResponseWriter, timeout time.Duration) *deadlineResponse {
	d := &deadlineResponse{ResponseWriter: w, rc: http.NewResponseController(w), timeout: timeout}
	d.rc.SetWriteDeadline(time.Now().Add(timeout)) //nolint:errcheck // unsupported only by test recorders
	return d
}

func (d *deadlineResponse) start() {
	if d.started {
		return
	}
	d.started = true
	if !d.streamed {
		d.rc.SetWriteDeadline(time.Now().Add(d.timeout)) //nolint:errcheck // unsupported only by test recorders
	}
}

func (d *deadlineResponse) WriteHeader(code int) {
	d.start()
	d.ResponseWriter.WriteHeader(code)
}

func (d *deadlineResponse) Write(p []byte) (int, error) {
	d.start()
	return d.ResponseWriter.Write(p)
}

func (d *deadlineResponse) Flush() { d.FlushError() } //nolint:errcheck // http.Flusher has no error

// FlushError is what http.ResponseController.Flush calls.
func (d *deadlineResponse) FlushError() error {
	d.start()
	return d.rc.Flush()
}

// SetWriteDeadline is what http.ResponseController.SetWriteDeadline calls:
// the handler manages the deadline from now on.
func (d *deadlineResponse) SetWriteDeadline(t time.Time) error {
	d.streamed = true
	return d.rc.SetWriteDeadline(t)
}

// Unwrap lets http.ResponseController reach the connection's other
// controls.
func (d *deadlineResponse) Unwrap() http.ResponseWriter { return d.ResponseWriter }

// streamWriter writes a streamed answer, moving the connection's write
// deadline streamStall ahead before each write and flush. A write that
// cannot complete in that time, because the client stopped reading, fails
// with os.ErrDeadlineExceeded, and so does every write after it. Writes also
// fail once the request's context is done.
type streamWriter struct {
	w     http.ResponseWriter
	rc    *http.ResponseController
	ctx   context.Context
	stall time.Duration
	// sent counts the bytes handed to w. Once it is non-zero, net/http has
	// sent (or buffered) a 200 status, which can no longer be changed.
	sent int64
}

func (s *Server) newStreamWriter(w http.ResponseWriter, r *http.Request) *streamWriter {
	return &streamWriter{w: w, rc: http.NewResponseController(w), ctx: r.Context(), stall: s.timeouts.streamStall}
}

// extend moves the write deadline. A ResponseWriter without deadlines (an
// httptest.ResponseRecorder) has nothing to move.
func (sw *streamWriter) extend() error {
	if err := sw.ctx.Err(); err != nil {
		return err
	}
	if err := sw.rc.SetWriteDeadline(time.Now().Add(sw.stall)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func (sw *streamWriter) Write(p []byte) (int, error) {
	if err := sw.extend(); err != nil {
		return 0, err
	}
	n, err := sw.w.Write(p)
	sw.sent += int64(n)
	return n, err
}

// Flush sends what net/http has buffered.
func (sw *streamWriter) Flush() error {
	if err := sw.extend(); err != nil {
		return err
	}
	if err := sw.rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}
