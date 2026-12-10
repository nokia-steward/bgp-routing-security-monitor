package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/metrics"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/telemetry"
)

// divergenceQueue is how many lists of differences may wait to be written.
// A list is made with the comparison locked and written by one goroutine,
// so a slow disk delays the files and never the RTR sessions. With the cap
// of --divergence-max-items a list holds at most that many items (about
// 150 bytes each), so the queue holds at most a few hundred megabytes.
const divergenceQueue = 16

// defaultDivergenceMaxItems is --divergence-max-items' default: the most
// differences a file lists. At about 240 bytes a line a file is then at
// most some 25 MB; a cache that lost a large trust anchor, or synced an
// empty set, has about a million, some 230 MB in one file.
const defaultDivergenceMaxItems = 100000

// divergenceDrain is how long the monitor waits, when it stops, for the
// lists still queued to be written.
const divergenceDrain = 30 * time.Second

// What became of a list of differences, as raven_rtr_divergence_files_total
// counts it: written to its file; failed, the file could not be written;
// dropped, not written at all, because too many lists were waiting or the
// monitor was stopping.
const (
	divergenceWritten = "written"
	divergenceFailed  = "failed"
	divergenceDropped = "dropped"
)

// divergenceReasons are the reasons a list is made for, as its file name
// and raven_rtr_divergence_files_total have them.
var divergenceReasons = []string{telemetry.ListOnDivergence, telemetry.ListOnDataRegressed, telemetry.ListOnSignal}

// divergenceFilePattern matches the name divergenceFileName gives a file,
// and divergenceTempPattern the name of its temporary file (os.CreateTemp
// puts digits after it). These are the only files the monitor removes from
// --divergence-dir.
var (
	divergenceFilePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+-[0-9]{8}T[0-9]{6}\.[0-9]{3}Z-(` +
		strings.Join(divergenceReasons, "|") + `)\.json$`)
	divergenceTempPattern = regexp.MustCompile(`^\.[A-Za-z0-9._-]+-[0-9]{8}T[0-9]{6}\.[0-9]{3}Z-(` +
		strings.Join(divergenceReasons, "|") + `)\.json\.[0-9]+$`)
)

// divergencePruneEvery is how often, with --divergence-keep keep, the
// monitor looks for files older than keep: a tenth of it, at least a
// minute and at most an hour. A file is removed at most that much later
// than keep.
func divergencePruneEvery(keep time.Duration) time.Duration {
	return min(max(keep/10, time.Minute), time.Hour)
}

// initDivergenceFileMetrics exports raven_rtr_divergence_files_total at 0
// for every cache, reason and result, so that an alert on its increase
// catches the first list that is not written.
func initDivergenceFileMetrics(caches []string) {
	for _, cache := range caches {
		for _, reason := range divergenceReasons {
			for _, result := range []string{divergenceWritten, divergenceFailed, divergenceDropped} {
				metrics.RTRDivergenceFiles.WithLabelValues(cache, reason, result).Add(0)
			}
		}
	}
}

// divergenceFiles writes the lists of differences that the comparison of
// several caches makes (--divergence-dir): one file a list, in dir. With
// keep (--divergence-keep) it removes the files older than that.
type divergenceFiles struct {
	dir  string
	keep time.Duration
	log  *slog.Logger

	mu     sync.Mutex
	closed bool
	// signalled is the number of lists asked for by SIGUSR1 that are
	// queued or being written: while there are any, a new SIGUSR1 is not
	// answered.
	signalled int
	queue     chan divergenceJob
	done      chan struct{}
}

type divergenceJob struct {
	name string
	list *telemetry.DivergenceList
}

// newDivergenceFiles creates dir if it is missing, removes the temporary
// files an earlier run left in it and, with keep, the files older than
// keep, and starts the writer, which with keep removes those again every
// divergencePruneEvery(keep).
func newDivergenceFiles(dir string, keep time.Duration, log *slog.Logger) (*divergenceFiles, error) {
	return startDivergenceFiles(dir, keep, divergencePruneEvery(keep), log)
}

// startDivergenceFiles is newDivergenceFiles with the interval between two
// looks for old files.
func startDivergenceFiles(dir string, keep, pruneEvery time.Duration, log *slog.Logger) (*divergenceFiles, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("--divergence-dir: %w", err)
	}
	d := &divergenceFiles{dir: dir, keep: keep, log: log, queue: make(chan divergenceJob, divergenceQueue), done: make(chan struct{})}
	d.removeTemps()
	d.prune()
	go func() {
		defer close(d.done)
		var tick <-chan time.Time
		if keep > 0 {
			t := time.NewTicker(pruneEvery)
			defer t.Stop()
			tick = t.C
		}
		for {
			select {
			case job, ok := <-d.queue:
				if !ok {
					return
				}
				d.write(job)
				if job.list.Reason == telemetry.ListOnSignal {
					d.mu.Lock()
					d.signalled--
					d.mu.Unlock()
				}
			case <-tick:
				d.prune()
			}
		}
	}()
	return d, nil
}

// ownFiles returns the regular files in dir whose names match pattern.
func (d *divergenceFiles) ownFiles(pattern *regexp.Regexp) []os.DirEntry {
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		d.log.Warn("could not read the directory of the lists of RTR caches' differences", "dir", d.dir, "error", err)
		return nil
	}
	var out []os.DirEntry
	for _, e := range entries {
		if e.Type().IsRegular() && pattern.MatchString(e.Name()) {
			out = append(out, e)
		}
	}
	return out
}

// removeTemps removes the temporary files that an earlier run, stopped
// while it wrote them, left in the directory. The monitor writes only
// through its writer, which has not started, so none of them is its own:
// the directory must not be shared with another monitor.
func (d *divergenceFiles) removeTemps() {
	n := 0
	for _, e := range d.ownFiles(divergenceTempPattern) {
		if err := os.Remove(filepath.Join(d.dir, e.Name())); err != nil && !os.IsNotExist(err) {
			d.log.Warn("could not remove a temporary file left by an earlier run", "file", filepath.Join(d.dir, e.Name()), "error", err)
			continue
		}
		n++
	}
	if n > 0 {
		d.log.Info("removed the temporary files an earlier run left", "dir", d.dir, "files", n)
	}
}

// prune removes, with keep, the files last modified more than keep ago.
func (d *divergenceFiles) prune() {
	if d.keep <= 0 {
		return
	}
	cutoff := time.Now().Add(-d.keep)
	n := 0
	for _, e := range d.ownFiles(divergenceFilePattern) {
		info, err := e.Info()
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(d.dir, e.Name())); err != nil && !os.IsNotExist(err) {
			d.log.Warn("could not remove an old list of an RTR cache's differences", "file", filepath.Join(d.dir, e.Name()), "error", err)
			continue
		}
		n++
	}
	if n > 0 {
		d.log.Info("removed the lists of RTR caches' differences older than --divergence-keep", "dir", d.dir, "files", n, "keep", d.keep)
	}
}

// divergenceFileName names the file of a list: the cache, the time the list
// was made at (UTC, to the millisecond) and why. Characters of the cache
// that do not belong in a file name (the colon before the port, the
// brackets of an IPv6 address) become "_". Two lists of one cache for one
// reason in one millisecond would have one name, and the later would
// replace the earlier.
func divergenceFileName(l *telemetry.DivergenceList) string {
	cache := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
			return r
		}
		return '_'
	}, l.Cache)
	return fmt.Sprintf("%s-%s-%s.json", cache, l.Generated.UTC().Format("20060102T150405.000Z"), l.Reason)
}

// accept takes a list to write and returns the name its file will have, or
// "" when it is not going to be written: telemetry.CrossCache.OnList's
// function, which must not block.
func (d *divergenceFiles) accept(l *telemetry.DivergenceList) string {
	name := divergenceFileName(l)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		metrics.RTRDivergenceFiles.WithLabelValues(l.Cache, l.Reason, divergenceDropped).Inc()
		return ""
	}
	select {
	case d.queue <- divergenceJob{name: name, list: l}:
		if l.Reason == telemetry.ListOnSignal {
			d.signalled++
		}
		return name
	default:
		metrics.RTRDivergenceFiles.WithLabelValues(l.Cache, l.Reason, divergenceDropped).Inc()
		d.log.Warn("too many lists of differences wait to be written, this one is dropped",
			"cache", l.Cache, "reason", l.Reason, "items", l.Len(), "dir", d.dir)
		return ""
	}
}

// write writes one list: to a temporary file first, renamed when it is
// whole, so that a reader never finds half a file. A failure is logged and
// nothing else: a full disk must not take the monitor down.
func (d *divergenceFiles) write(job divergenceJob) {
	path := filepath.Join(d.dir, job.name)
	err := func() error {
		f, err := os.CreateTemp(d.dir, "."+job.name+".*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name()) // gone already when the rename worked
		if err := job.list.Write(f); err != nil {
			f.Close()
			return err
		}
		if err := f.Chmod(0o644); err != nil {
			f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		return os.Rename(f.Name(), path)
	}()
	l := job.list
	if err != nil {
		metrics.RTRDivergenceFiles.WithLabelValues(l.Cache, l.Reason, divergenceFailed).Inc()
		d.log.Warn("could not write the list of an RTR cache's differences", "file", path, "error", err)
		return
	}
	metrics.RTRDivergenceFiles.WithLabelValues(l.Cache, l.Reason, divergenceWritten).Inc()
	d.log.Info("wrote the list of an RTR cache's differences", "file", path, "cache", l.Cache, "reason", l.Reason,
		"items", l.Len(), "total", l.Total, "truncated", l.Truncated, "counts", l.Counts, "settling", l.Settling)
}

// signalBusy says whether lists asked for by SIGUSR1 are still queued or
// being written.
func (d *divergenceFiles) signalBusy() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.signalled > 0
}

// close writes what is waiting, for divergenceDrain at most, and stops the
// writer. Lists handed to accept after it are dropped.
func (d *divergenceFiles) close() { d.closeWithin(divergenceDrain) }

// closeWithin is close with a limit on the wait: past it the lists not yet
// written are given up (a file being written stays a temporary file, which
// a reader does not take for a list), and that is logged.
func (d *divergenceFiles) closeWithin(limit time.Duration) {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.queue)
	}
	d.mu.Unlock()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-d.done:
	case <-t.C:
		d.log.Warn("lists of RTR caches' differences were still being written when the monitor stopped: given up",
			"dir", d.dir, "queued", len(d.queue), "waited", limit)
	}
}

// watchListSignals asks for listSignals (SIGUSR1) and returns the channel
// they arrive on and a function that stops asking. From then on the signal
// no longer ends the process, which is Go's default for it.
func watchListSignals() (<-chan os.Signal, func()) {
	if len(listSignals) == 0 {
		return nil, func() {}
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, listSignals...)
	return ch, func() { signal.Stop(ch) }
}

// listOnSignal makes the list of every compared cache's differences
// each time a signal arrives on sigs (watchListSignals), until ctx is done.
// cmp is nil with one cache, and files nil without --divergence-dir: the
// signal is then answered with a log line. So is a signal that arrives while
// the lists of an earlier one are still queued or being written: lists made
// one after another would hold much the same data and fill the queue.
func listOnSignal(ctx context.Context, sigs <-chan os.Signal, cmp *telemetry.CrossCache, files *divergenceFiles, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case sig := <-sigs:
			switch {
			case cmp == nil:
				log.Warn("nothing to list: one cache is monitored, so there are no differences between caches", "signal", sig.String())
			case files == nil:
				log.Warn("nothing to list: no --divergence-dir to write the differences between the caches to", "signal", sig.String())
			case files.signalBusy():
				log.Warn("the lists of an earlier signal are still being written: this signal is ignored", "signal", sig.String())
			default:
				if n := cmp.ListAll(telemetry.ListOnSignal); n == 0 {
					log.Warn("nothing to list: fewer than two caches are compared now", "signal", sig.String())
				} else {
					log.Info("listing the differences of every compared cache", "signal", sig.String(), "caches", n)
				}
			}
		}
	}
}
