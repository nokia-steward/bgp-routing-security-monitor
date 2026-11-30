package server

import (
	"bytes"
	"context"
	"fmt"
	"html"
	"net"
	"net/http"
	"runtime"
	"runtime/pprof"
	"runtime/trace"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The pprof endpoint deliberately does not import net/http/pprof. That
// package registers its handlers on http.DefaultServeMux in init(), so merely
// linking it would expose profiling on any server that falls back to the
// default mux, whether or not debug.pprof is enabled. The handlers below serve
// the same paths and formats straight from runtime/pprof, on a mux of their
// own, so `go tool pprof` works against them unchanged.

const (
	// pprofReadHeaderTimeout bounds slow clients. There is no write timeout:
	// a CPU profile or trace legitimately holds the response open for as
	// many seconds as the caller asks for.
	pprofReadHeaderTimeout = 10 * time.Second

	pprofDefaultCPUSeconds   = 30
	pprofDefaultTraceSeconds = 1

	// pprofShutdownGrace is how long shutdown waits for in-flight profiles
	// and traces to be cut short and delivered before it drops their
	// connections. Stopping the CPU profiler takes up to one 100ms sampling
	// period, so this is ample.
	pprofShutdownGrace = time.Second

	// pprofHandlerWait bounds how long shutdown waits, after the grace above,
	// for pprof handlers to return. Every handler here ends promptly once its
	// connection is closed; this bound is for one that does not, which must
	// not hold up the daemon's shutdown.
	pprofHandlerWait = 5 * time.Second
)

// pprofShutdownBounds are the two shutdown waits, separate so tests can
// shorten them.
type pprofShutdownBounds struct {
	grace       time.Duration // Shutdown, before falling back to Close
	handlerWait time.Duration // for handlers to return, after that
}

// startPprof opens the debug.pprof listener and serves runtime profiles on it
// until ctx is cancelled, registering the server goroutine on wg. It returns
// the bound address, or nil when pprof is disabled or the listener could not
// be opened. A listen failure is logged rather than returned: a diagnostics
// endpoint must never keep the daemon from running.
func (s *Server) startPprof(ctx context.Context, wg *sync.WaitGroup) net.Addr {
	addr := s.cfg.Debug.Pprof.Listen
	if addr == "" {
		return nil
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.log.Error("failed to start pprof endpoint", "addr", addr, "error", err)
		return nil
	}
	bound := ln.Addr()

	// Judge exposure by the address actually bound, not the configured
	// string, so hostnames and empty hosts (":6060" binds every interface)
	// are classified by what they resolved to.
	if !isLoopbackAddr(bound) {
		s.log.Warn("pprof endpoint is exposed beyond localhost; it is unauthenticated and profiles reveal process memory contents",
			"addr", bound.String())
	}

	s.servePprof(ctx, wg, ln, newPprofMux(ctx.Done()),
		pprofShutdownBounds{grace: pprofShutdownGrace, handlerWait: pprofHandlerWait})
	s.log.Info("pprof endpoint started", "addr", bound.String(), "path", "/debug/pprof/")
	return bound
}

// servePprof serves h on ln until ctx is cancelled, registering the server
// goroutine on wg. wg drains once the server has shut down and its handlers
// have returned, or once bounds.handlerWait has passed with some still
// running; those are logged and left behind.
func (s *Server) servePprof(ctx context.Context, wg *sync.WaitGroup, ln net.Listener, h http.Handler, bounds pprofShutdownBounds) {
	handlers := newPprofHandlers()
	srv := &http.Server{Handler: handlers.track(h), ReadHeaderTimeout: pprofReadHeaderTimeout}

	wg.Add(1)
	go func() {
		defer wg.Done()
		// Close drops connections but does not wait for their handlers, so
		// without this a CPU profile or trace could still be switched on
		// after wg drains.
		defer func() {
			if left := handlers.closeAndWait(bounds.handlerWait); len(left) > 0 {
				s.log.Warn("pprof handlers still running after shutdown; not waiting for them",
					"count", len(left), "paths", left, "waited", bounds.handlerWait)
			}
		}()
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			<-ctx.Done()
			// Shutdown does not cancel request contexts, so the profile and
			// trace handlers also watch ctx: they end early, deliver what they
			// have, and let Shutdown finish. Close is the backstop for a
			// client that will not read its response.
			sctx, cancel := context.WithTimeout(context.Background(), bounds.grace)
			defer cancel()
			if err := srv.Shutdown(sctx); err != nil {
				srv.Close()
			}
		}()
		if err := srv.Serve(ln); err != http.ErrServerClosed {
			s.log.Error("pprof server error", "error", err)
			return
		}
		// Serve returns as soon as Shutdown starts; stay registered on wg
		// until the in-flight handlers have finished too.
		<-stopped
	}()
}

// pprofHandlers tracks the handlers running on the pprof server, by request
// path, so shutdown can wait for them and name any that will not return.
type pprofHandlers struct {
	mu      sync.Mutex
	closed  bool
	next    uint64
	running map[uint64]string // request id -> URL path
	idle    chan struct{}     // closed once closed is set and running is empty
}

func newPprofHandlers() *pprofHandlers {
	return &pprofHandlers{running: map[uint64]string{}, idle: make(chan struct{})}
}

// track wraps h so that each request is recorded while it runs. Requests that
// arrive after closeAndWait has begun are refused, so the set of running
// handlers can only shrink once shutdown is waiting on it.
func (p *pprofHandlers) track(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			http.Error(w, "pprof endpoint is shutting down", http.StatusServiceUnavailable)
			return
		}
		id := p.next
		p.next++
		p.running[id] = r.URL.Path
		p.mu.Unlock()
		defer func() {
			p.mu.Lock()
			delete(p.running, id)
			if p.closed && len(p.running) == 0 {
				close(p.idle)
			}
			p.mu.Unlock()
		}()
		h.ServeHTTP(w, r)
	})
}

// closeAndWait refuses new requests and waits up to d for the running ones to
// return. It returns the sorted paths of any still running when d is up, nil
// if all returned. The handlers on this server are already ending by then:
// profiles and traces watch the shutdown signal, and after Close their writes
// fail at once.
func (p *pprofHandlers) closeAndWait(d time.Duration) []string {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		if len(p.running) == 0 {
			close(p.idle)
		}
	}
	p.mu.Unlock()

	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-p.idle:
		return nil
	case <-t.C:
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	left := make([]string, 0, len(p.running))
	for _, path := range p.running {
		left = append(left, path)
	}
	sort.Strings(left)
	return left
}

// isLoopbackAddr reports whether a is a TCP address on a loopback interface
// (127.0.0.0/8 or ::1). The unspecified address (0.0.0.0, ::) is not.
func isLoopbackAddr(a net.Addr) bool {
	tcp, ok := a.(*net.TCPAddr)
	return ok && tcp.IP.IsLoopback()
}

// newPprofMux returns a fresh mux serving the /debug/pprof/ endpoints. A CPU
// profile or trace in progress ends early, with what it has so far, when stop
// is closed.
func newPprofMux(stop <-chan struct{}) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprofIndex)
	mux.HandleFunc("/debug/pprof/profile", func(w http.ResponseWriter, r *http.Request) {
		pprofCPUProfile(w, r, stop)
	})
	mux.HandleFunc("/debug/pprof/trace", func(w http.ResponseWriter, r *http.Request) {
		pprofTrace(w, r, stop)
	})
	return mux
}

// pprofIndex serves a named runtime profile (heap, allocs, goroutine, block,
// mutex, threadcreate) at /debug/pprof/<name>, and an index of them at
// /debug/pprof/.
func pprofIndex(w http.ResponseWriter, r *http.Request) {
	if name := strings.TrimPrefix(r.URL.Path, "/debug/pprof/"); name != "" {
		pprofNamed(w, r, name)
		return
	}

	profiles := pprof.Profiles()
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].Name() < profiles[j].Name() })

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintln(w, "<html><head><title>RAVEN /debug/pprof/</title></head><body><h1>/debug/pprof/</h1><ul>")
	for _, p := range profiles {
		name := html.EscapeString(p.Name())
		fmt.Fprintf(w, "<li><a href=\"%s?debug=1\">%s</a> (%d)</li>\n", name, name, p.Count())
	}
	fmt.Fprintf(w, "<li><a href=\"profile\">profile</a> (CPU, %ds by default)</li>\n", pprofDefaultCPUSeconds)
	fmt.Fprintf(w, "<li><a href=\"trace\">trace</a> (execution trace, %ds by default)</li>\n", pprofDefaultTraceSeconds)
	fmt.Fprintln(w, "</ul></body></html>")
}

// pprofNamed writes one runtime/pprof profile. debug=0 (the default) is the
// gzipped protobuf format go tool pprof reads; debug=1 and 2 are text.
// gc=1 on the heap profile runs a GC first so the in-use figures are current.
func pprofNamed(w http.ResponseWriter, r *http.Request, name string) {
	p := pprof.Lookup(name)
	if p == nil {
		pprofError(w, http.StatusNotFound, "unknown profile "+strconv.Quote(name))
		return
	}
	if r.FormValue("seconds") != "" {
		// net/http/pprof computes a delta here; take two snapshots and
		// compare them with `go tool pprof -base` instead.
		pprofError(w, http.StatusBadRequest, "seconds= delta profiles are not supported; diff two snapshots with go tool pprof -base")
		return
	}
	debug, _ := strconv.Atoi(r.FormValue("debug"))
	if name == "heap" && r.FormValue("gc") != "" {
		runtime.GC()
	}

	w.Header().Set("X-Content-Type-Options", "nosniff")
	if debug != 0 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	}
	// A write error here means the client went away mid-profile; there is
	// nobody left to report it to.
	_ = p.WriteTo(w, debug)
}

// pprofCPUProfile serves a CPU profile covering the next seconds= seconds.
//
// The profile is collected into a buffer, not straight into w: StartCPUProfile
// hands its writer to a runtime goroutine that writes until StopCPUProfile
// returns, and an http.ResponseWriter must not be used from two goroutines.
// With the buffer, only this goroutine ever touches w.
func pprofCPUProfile(w http.ResponseWriter, r *http.Request, stop <-chan struct{}) {
	var buf bytes.Buffer
	if err := pprof.StartCPUProfile(&buf); err != nil {
		// Typically another profile is already running; nothing has been
		// written yet, so the caller gets a real error status.
		pprofError(w, http.StatusInternalServerError, "could not enable CPU profiling: "+err.Error())
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="profile"`)
	// Send the 200 now: the profile itself only arrives at the end, and this
	// tells the caller that profiling is actually running.
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	pprofSleep(r, pprofSeconds(r, pprofDefaultCPUSeconds), stop)
	// StopCPUProfile returns only once the profile writer has finished with
	// buf, so reading it afterwards is safe.
	pprof.StopCPUProfile()
	// A write error means the client went away; nobody is left to tell.
	_, _ = w.Write(buf.Bytes())
}

// pprofTrace serves an execution trace covering the next seconds= seconds.
//
// Unlike the CPU profile, the trace streams into w directly. That is safe
// because this handler does not touch w between trace.Start and trace.Stop,
// and Stop returns only once the trace writer is done with it.
func pprofTrace(w http.ResponseWriter, r *http.Request, stop <-chan struct{}) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="trace"`)
	if err := trace.Start(w); err != nil {
		pprofError(w, http.StatusInternalServerError, "could not enable tracing: "+err.Error())
		return
	}
	pprofSleep(r, pprofSeconds(r, pprofDefaultTraceSeconds), stop)
	trace.Stop()
}

// pprofSeconds parses the seconds= query parameter, falling back to def for
// a missing, malformed or non-positive value.
func pprofSeconds(r *http.Request, def float64) time.Duration {
	sec, err := strconv.ParseFloat(r.FormValue("seconds"), 64)
	if err != nil || sec <= 0 {
		sec = def
	}
	return time.Duration(sec * float64(time.Second))
}

// pprofSleep waits for d, until the request is abandoned, or until stop is
// closed at shutdown, so a long CPU profile ends with the daemon instead of
// leaving profiling switched on.
func pprofSleep(r *http.Request, d time.Duration, stop <-chan struct{}) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-r.Context().Done():
	case <-stop:
	}
}

// pprofError replaces the profile download headers with a plain-text error.
func pprofError(w http.ResponseWriter, status int, msg string) {
	w.Header().Del("Content-Disposition")
	http.Error(w, msg, status)
}
