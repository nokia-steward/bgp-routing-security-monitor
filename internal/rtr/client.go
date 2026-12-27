package rtr

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/metrics"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/telemetry"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// RTR PDU types (RFC 8210)
const (
	PDUSerialNotify  uint8 = 0
	PDUSerialQuery   uint8 = 1
	PDUResetQuery    uint8 = 2
	PDUCacheResponse uint8 = 3
	PDUIPv4Prefix    uint8 = 4
	PDUIPv6Prefix    uint8 = 6
	PDUEndOfData     uint8 = 7
	PDUCacheReset    uint8 = 8
	PDUErrorReport   uint8 = 10
	PDUASPA          uint8 = 11 // RTR v2 (draft-ietf-sidrops-8210bis)
)

// RTR header is 8 bytes: version(1) + type(1) + sessionID(2) + length(4)
const rtrHeaderLen = 8

// maxPDULen bounds an RTR PDU RAVEN accepts. The largest legitimate ones,
// an ASPA PDU listing every provider of one customer or an Error Report
// carrying an encapsulated PDU and its text, are far below it. readPDU
// allocates the payload at the length the header gives, so without a bound
// one header from the cache could allocate up to 4 GB.
const maxPDULen = 1 << 20

// Error Report codes (RFC 8210 §12). In an Error Report the header's
// session ID field carries the code.
const (
	// errCodeCorruptData (RFC 8210 §12, code 0) is fatal in the RFC: send
	// an Error Report and drop the session. RAVEN instead counts a PDU it
	// cannot parse as a client fault, skips it and resyncs (healResync), as
	// for codes 6 and 7: dropping the session would leave all of this
	// cache's other data to go stale. A cache that keeps serving the same
	// PDU is resynced at most once per healEvery.
	errCodeCorruptData           uint16 = 0
	errCodeNoDataAvailable       uint16 = 2
	errCodeUnsupportedProtoVer   uint16 = 4
	errCodeWithdrawalUnknown     uint16 = 6
	errCodeDuplicateAnnouncement uint16 = 7
)

// End of Data timing (RFC 8210 §6): defaults when the cache sends none
// (version 0) and the allowed ranges, in seconds.
const (
	defaultRefresh = 3600
	defaultRetry   = 600
	defaultExpire  = 7200
)

var (
	refreshRange = [2]uint32{1, 86400}
	retryRange   = [2]uint32{1, 7200}
	expireRange  = [2]uint32{600, 172800}
)

// errCacheNotReady marks a session the cache ended with Error Report code 2
// (No Data Available): it is still building its data set, typically just
// after it started. Retry later at the same protocol version.
var errCacheNotReady = errors.New("cache has no data available yet")

// CacheNotReady reports whether err, as the SetOnSessionEnd callback gets
// it, is a session the cache ended with Error Report code 2 (No Data
// Available). The client logs that below the warning level, as it is not a
// fault, so a caller that shows warnings only has nothing to show for it.
func CacheNotReady(err error) bool { return errors.Is(err, errCacheNotReady) }

// errVersionUpgrade ends a downgraded session after a re-probe found that the
// cache now supports the configured version.
var errVersionUpgrade = errors.New("cache now supports a higher RTR protocol version")

// errVersionDowngrade ends a session the cache turned down during version
// negotiation (Error Report code 4 before any Cache Response). The client
// reconnects at once, at the lower version negotiatedVersion now holds.
var errVersionDowngrade = errors.New("cache does not support this RTR protocol version")

// errNoResponse ends a session whose query went unanswered for the Retry
// Interval.
var errNoResponse = errors.New("no response from cache within the retry interval")

// errorReportError ends a session the cache ended with an Error Report. It
// wraps errCacheNotReady (code 2) or errVersionDowngrade where those apply.
type errorReportError struct {
	code uint16
	err  error
}

func (e *errorReportError) Error() string { return e.err.Error() }
func (e *errorReportError) Unwrap() error { return e.err }

// defaultHealEvery is the least time between two self-healing resyncs of
// one cache (healResync).
const defaultHealEvery = 5 * time.Minute

// defaultVersionReprobe is how often a downgraded client re-probes the cache
// at the configured version unless SetVersionReprobeInterval says otherwise.
const defaultVersionReprobe = time.Hour

// probeTimeout bounds a version re-probe's connection and first reply.
const probeTimeout = 30 * time.Second

// rtrKeepAlive detects a dead cache or path within about two minutes (60s
// idle, then 4 probes 15s apart) whether or not a query is outstanding.
// Without it a session idle between polls could sit on a dead connection
// until the next poll's Retry Interval ran out.
var rtrKeepAlive = net.KeepAliveConfig{
	Enable:   true,
	Idle:     60 * time.Second,
	Interval: 15 * time.Second,
	Count:    4,
}

// Client maintains an RTR session with a single RPKI validator cache.
type Client struct {
	address         string
	transport       string // "tcp" (default) or "tls"
	tlsCfg          *tls.Config
	vrpStore        *store.VRPStore
	aspaStore       *store.ASPAStore
	log             *slog.Logger
	retryMin        time.Duration
	retryMax        time.Duration
	hasReset        bool
	fullSyncPending bool  // true between Reset Query send and EndOfData receive
	configVersion   uint8 // configured starting version; reset to this on each session
	protoVersion    uint8 // RTR protocol version (0, 1, or 2)
	// sessionVersion is protoVersion as of the last session established,
	// for ProtocolVersion; 0 before the first.
	sessionVersion atomic.Uint32
	onUpdate       func(*store.Delta)
	onSync         func()
	onSyncEvent    func(telemetry.SessionEvent)
	onDisconnect   func(telemetry.DisconnectReason)
	onEstablished  func(version uint8)
	onSessionEnd   func(err error, connected bool)
	// received counts the prefix and ASPA PDUs of the current session, for
	// RecordsReceived.
	received   atomic.Uint64
	lastSerial atomic.Uint32 // serial, for Serial
	// lastSession is the session ID of the last End of Data, for
	// SessionID.
	lastSession atomic.Uint32
	// lastSerialChange is when an End of Data last brought a new serial
	// (the first included), in Unix nanoseconds; 0 before any. For
	// LastSerialChange.
	lastSerialChange atomic.Int64
	readyOnce        sync.Once
	ready            chan struct{}

	// negotiatedVersion is the version the next session opens at. It
	// starts at configVersion and is lowered only when the cache rejects a
	// version with Error Report code 4 (Unsupported Protocol Version),
	// answers at a lower one, or drops the connection before answering the
	// first query (see dropTrial). Never when pinned.
	negotiatedVersion uint8

	// pinned holds every session at configVersion: no fallback of any kind
	// and no re-probe (SetVersionPinned).
	pinned bool

	// A cache that does not speak a version may close or reset the
	// connection instead of sending Error Report code 4. The first session
	// that ends that way, before any response to its first query, lowers the
	// version by one for a single trial session (dropTrial, from
	// dropTrialFrom). If the trial also gets no response, the client goes
	// back to dropTrialFrom with its normal backoff, and does not lower the
	// version on a drop again (dropRetryUsed) until some session gets a
	// response. Owned by the goroutine running Start.
	dropTrial     bool
	dropTrialFrom uint8
	dropRetryUsed bool
	// sessionResponded is whether the current session received any PDU;
	// sessionDialed whether it connected at all.
	sessionResponded bool
	sessionDialed    bool

	// State of the cache's data as of the last End of Data. Owned by the
	// goroutine running Start.
	sessionID   uint16
	serial      uint32
	haveSerial  bool
	refresh     uint32 // seconds (see unit)
	retry       uint32
	expire      uint32
	expireTimer *time.Timer // fires Expire after the last End of Data
	// expireOverride, if not 0, replaces the cache's Expire Interval
	// (rtr.expire-interval, clamped by ExpireOverride).
	expireOverride uint32
	expired        bool
	sessionSynced  bool // the current session has completed a sync

	// unit is what one second of an End of Data interval lasts. Only tests
	// shorten it.
	unit time.Duration

	// Version re-probing after a downgrade: how often, and when the cache
	// last turned the configured version down.
	reprobeInterval time.Duration
	downgradedAt    time.Time

	// connHook, if set, sees each session's connection. Tests only.
	connHook func(net.Conn)
	// pduHook, if set, is called after each PDU is applied. Tests only.
	pduHook func(pduType uint8)

	// Telemetry (optional). A nil recorder is a safe no-op.
	tel           *telemetry.Recorder
	syncStart     time.Time // when the current sync's query was sent
	lastSyncTime  time.Time // EndOfData time of the previous completed sync
	vrpAnnounced  int       // per-sync PDU counters, reset on each Cache Response
	vrpWithdrawn  int
	aspaAnnounced int
	aspaWithdrawn int
	// vrpNet and aspaNet are an incremental sync's net change per record at
	// this cache: +1 for one it came to hold, -1 for one it stopped holding,
	// 0 for one it holds as before (Fort's announce-then-withdraw, a record
	// announced and withdrawn again). Reset on each Cache Response; End of
	// Data counts them into the sync record's vrp_added, vrp_removed,
	// aspa_added and aspa_removed. A full sync's come from ReplaceOwner.
	vrpNet  map[types.VRP]int8
	aspaNet map[uint32]int8
	// faults counts this sync's PDUs in error by RFC 8210 error code (6,
	// 7), faultFirst describes the first of each; reset on each Cache
	// Response and reported at End of Data (reportFaults).
	faults     map[uint16]int
	faultFirst map[uint16]string

	// vrpStage and aspaStage build a full sync's data aside from the
	// stores, swapped in at its End of Data; nil outside a full sync.
	vrpStage  *store.VRPStage
	aspaStage *store.ASPAStage

	// Self-healing resyncs (healResync): at most one per healEvery; lastHeal
	// is when the last was sent, by the clock now.
	healEvery time.Duration
	lastHeal  time.Time
	now       func() time.Time

	// owner is this client's owner in the shared VRP and ASPA stores.
	owner store.Owner

	// delta records how the current sync changes the stores; reset on
	// each Cache Response and handed to onUpdate at End of Data.
	delta *store.DeltaRecorder

	// RTR update impact (store.Update). fullReason is why the pending full
	// sync was asked for (store.FullSync*). aspaBefore holds, for each
	// customer an incremental sync touches, this cache's record and the
	// union before its first change; nil outside an incremental sync.
	// impactItems caps the update's item lists. prev* are the cache's data
	// as of the last End of Data (havePrev: there was one).
	fullReason  string
	aspaBefore  map[uint32]aspaBefore
	impactItems int
	havePrev    bool
	prevFP      string
	prevVRPs    int
	prevASPAs   int
}

// aspaBefore is a customer's record at this cache and the union, before the
// sync's first change to it.
type aspaBefore struct{ own, union []uint32 }

// DefaultImpactItems is how many records an update's item lists hold by
// default (rtr.impact.items).
const DefaultImpactItems = 50

// SetImpactItems sets how many records each of an update's item lists holds
// (store.Changes); n below 0 keeps the default.
func (c *Client) SetImpactItems(n int) {
	if n >= 0 {
		c.impactItems = n
	}
}

// NewClient creates an RTR client that syncs VRPs into the given store.
// transport selects the wire encoding: "tcp" (default, plaintext) or "tls".
// tlsCfg is consulted only when transport == "tls"; it may be nil, in which
// case the system root CA pool is used and no client certificate is presented.
func NewClient(address string, transport string, tlsCfg *config.TLSConfig, vrpStore *store.VRPStore, aspaStore *store.ASPAStore, configVersion uint8, log *slog.Logger) (*Client, error) {
	if transport == "" {
		transport = "tcp"
	}
	logger := log.With("subsystem", "rtr", "cache", address)
	owner, ok := store.Unowned, true
	if vrpStore != nil { // only tests that never sync pass none
		owner, ok = vrpStore.NewOwner()
	}
	if !ok {
		return nil, fmt.Errorf("RTR cache %s: more than %d caches share one VRP store", address, store.MaxOwners-1)
	}

	c := &Client{
		address:       address,
		transport:     transport,
		vrpStore:      vrpStore,
		aspaStore:     aspaStore,
		owner:         owner,
		log:           logger,
		retryMin:      5 * time.Second,
		retryMax:      60 * time.Second,
		configVersion: configVersion,
		protoVersion:  configVersion,
		impactItems:   DefaultImpactItems,
		ready:         make(chan struct{}),

		negotiatedVersion: configVersion,
		refresh:           defaultRefresh,
		retry:             defaultRetry,
		expire:            defaultExpire,
		unit:              time.Second,
		reprobeInterval:   defaultVersionReprobe,
		healEvery:         defaultHealEvery,
		now:               time.Now,
	}

	if transport == "tls" {
		built, err := buildTLSConfig(tlsCfg, logger)
		if err != nil {
			return nil, err
		}
		c.tlsCfg = built
	}

	return c, nil
}

// buildTLSConfig assembles a *tls.Config from the user-supplied paths.
// A nil cfg or empty CA falls back to the system root pool.
func buildTLSConfig(cfg *config.TLSConfig, log *slog.Logger) (*tls.Config, error) {
	out := &tls.Config{MinVersion: cfg.TLSMinVersion()}

	if cfg == nil || cfg.CA == "" {
		log.Warn("RTR TLS configured without a custom CA; using system root pool")
	} else {
		pem, err := os.ReadFile(cfg.CA)
		if err != nil {
			return nil, fmt.Errorf("read RTR TLS CA %q: %w", cfg.CA, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("parse RTR TLS CA %q: no PEM certificates found", cfg.CA)
		}
		out.RootCAs = pool
	}

	if cfg != nil && cfg.Cert != "" && cfg.Key != "" {
		cert, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
		if err != nil {
			return nil, fmt.Errorf("load RTR TLS client cert: %w", err)
		}
		out.Certificates = []tls.Certificate{cert}
	}

	return out, nil
}

// Ready returns a channel that is closed after the first successful RTR sync.
func (c *Client) Ready() <-chan struct{} {
	return c.ready
}

// recorder returns the current sync's delta recorder. Data arriving without
// a Cache Response first starts a Full one: nothing says what it patched.
func (c *Client) recorder() *store.DeltaRecorder {
	if c.delta == nil {
		c.delta = store.NewDeltaRecorder(true)
	}
	return c.delta
}

// SetOnUpdate sets a callback invoked after a sync that changed the VRP or
// ASPA data: a full sync, a new serial, or any records applied. A poll that
// finds the cache's serial unchanged does not call it. fn receives what the
// sync changed; a Full delta means the stores were rebuilt.
func (c *Client) SetOnUpdate(fn func(*store.Delta)) {
	c.onUpdate = fn
}

// ProtocolVersion returns the RTR protocol version of the cache's current (or
// last) session: 2 means its data includes ASPA. 0 before any session. Safe
// from any goroutine; from the OnSync callback it is the synced session's.
func (c *Client) ProtocolVersion() uint8 { return uint8(c.sessionVersion.Load()) }

// SetOnSync sets a callback invoked after every completed sync (End of
// Data), whether or not the data changed. For a sync that changed the data
// it runs after the update callback.
func (c *Client) SetOnSync(fn func()) {
	c.onSync = fn
}

// SetOnSyncEvent sets a callback run at every End of Data with the sync's
// telemetry record (the one recorded with SetTelemetry, set or not): its
// serial, counts and data_fingerprint. It runs on the client's goroutine,
// before the SetOnSync callback, and must not block.
func (c *Client) SetOnSyncEvent(fn func(telemetry.SessionEvent)) {
	c.onSyncEvent = fn
}

// DataFingerprint returns the fingerprint of the VRPs and ASPA records this
// client's cache holds now (see store.Fingerprint): equal for equal sets,
// whatever order or session they came in.
func (c *Client) DataFingerprint() store.Fingerprint {
	var fp store.Fingerprint
	if c.vrpStore != nil {
		fp = fp.Add(c.vrpStore.OwnerFingerprint(c.owner))
	}
	if c.aspaStore != nil {
		fp = fp.Add(c.aspaStore.OwnerFingerprint(c.owner))
	}
	return fp
}

// SetOnDisconnect sets a callback invoked each time a session that
// connected ends, with the reason (the same as the disconnected telemetry
// event's disconnect_reason). It runs on the goroutine running Start and
// must not block. Call before Start.
func (c *Client) SetOnDisconnect(fn func(telemetry.DisconnectReason)) {
	c.onDisconnect = fn
}

// SetOnEstablished sets a callback invoked when the cache first answers in
// a session, with the RTR version the session runs at. It runs on the
// goroutine running Start and must not block. Call before Start.
func (c *Client) SetOnEstablished(fn func(version uint8)) {
	c.onEstablished = fn
}

// SetOnSessionEnd sets a callback invoked each time a session ends while
// Start is still running, with the error that ended it and whether it had
// connected at all (false: the dial itself failed, as with a refused
// connection or a name that does not resolve). It runs on the goroutine
// running Start, before the reconnect backoff, and must not block. Call
// before Start.
func (c *Client) SetOnSessionEnd(fn func(err error, connected bool)) {
	c.onSessionEnd = fn
}

// RecordsReceived returns how many prefix and ASPA PDUs the current session
// has received so far (announcements and withdrawals). Safe from any
// goroutine.
func (c *Client) RecordsReceived() uint64 { return c.received.Load() }

// Serial returns the cache's serial as of the last End of Data: from the
// update and sync callbacks, the serial of the sync that called them. Safe
// from any goroutine.
func (c *Client) Serial() uint32 { return c.lastSerial.Load() }

// SessionID returns the session ID of the last End of Data; 0 before the
// first. Safe from any goroutine.
func (c *Client) SessionID() uint16 { return uint16(c.lastSession.Load()) }

// CacheID identifies the cache in what RAVEN reports about it (explain's
// cache_id). It is the configured address today; every reader goes through
// this accessor, so a configured name can replace the address later (the
// RP-health federation publishes slugs) without changing them.
func (c *Client) CacheID() string { return c.address }

// Owner is this client's owner in the shared VRP and ASPA stores: the bit
// its records carry in the published VRP index's owner masks and the key of
// its provider sets in the ASPA store.
func (c *Client) Owner() store.Owner { return c.owner }

// LastSerialChange is when an End of Data last brought a new serial, the
// first sync included; zero before any sync.
func (c *Client) LastSerialChange() time.Time {
	ns := c.lastSerialChange.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}

// SetReconnectBackoff sets the least and the most the client waits before
// reconnecting after a session ends (5 s and 60 s by default), doubling in
// between. Tests use it to reconnect at once.
func (c *Client) SetReconnectBackoff(least, most time.Duration) {
	c.retryMin, c.retryMax = least, max(least, most)
}

// SetVersionPinned, with pinned true, holds every session at the configured
// version: a cache that rejects it (Error Report code 4), drops the
// connection or answers at another version is retried at the same version
// with the normal backoff, never at a lower one. Call before Start.
func (c *Client) SetVersionPinned(pinned bool) { c.pinned = pinned }

// SetVersionReprobeInterval sets how often, after a cache has made the client
// downgrade, it checks whether the cache now supports the configured version
// (default one hour). Zero or less keeps the default.
func (c *Client) SetVersionReprobeInterval(d time.Duration) {
	if d > 0 {
		c.reprobeInterval = d
	}
}

// ExpireOverride returns the Expire Interval, in seconds, that a configured
// rtr.expire-interval sets: the value clamped to RFC 8210's range (600 to
// 172800 seconds, §6), and whether it had to be clamped. Zero or less is
// unset: 0, and each cache's own interval applies.
func ExpireOverride(seconds int) (effective uint32, clamped bool) {
	if seconds <= 0 {
		return 0, false
	}
	v := uint32(min(seconds, int(expireRange[1])))
	if v < expireRange[0] {
		v = expireRange[0]
	}
	return v, int(v) != seconds
}

// SetExpireOverride makes seconds (from ExpireOverride) the Expire Interval
// in place of the one each End of Data carries; 0 keeps the cache's.
func (c *Client) SetExpireOverride(seconds uint32) {
	c.expireOverride = seconds
	if seconds != 0 {
		c.expire = seconds
	}
}

// ExpireInterval returns the Expire Interval in effect, in seconds: the
// override if one is set, else the last End of Data's (the default before
// the first).
func (c *Client) ExpireInterval() uint32 { return c.expire }

// SetTelemetry attaches a telemetry recorder. Passing nil (or never calling
// this) disables telemetry; all recording calls become no-ops.
func (c *Client) SetTelemetry(rec *telemetry.Recorder) {
	c.tel = rec
}

// Start connects to the RTR cache and maintains the session.
// Reconnects with exponential backoff on failure. Blocks until ctx is cancelled.
func (c *Client) Start(ctx context.Context) {
	retryDelay := c.retryMin
	metrics.RTRDataExpired.WithLabelValues(c.address).Set(0)
	defer func() {
		if c.expireTimer != nil {
			c.expireTimer.Stop()
		}
	}()

	for {
		if ctx.Err() != nil {
			return
		}

		c.sessionSynced, c.sessionResponded, c.sessionDialed = false, false, false
		err := c.runSession(ctx)
		if ctx.Err() != nil {
			return
		}
		if c.sessionSynced {
			retryDelay = c.retryMin
		}
		if c.onSessionEnd != nil {
			c.onSessionEnd(err, c.sessionDialed)
		}
		if ctx.Err() != nil { // the callback can end the run
			return
		}
		retryNow := c.negotiateAfterSession(err)

		switch {
		case errors.Is(err, errVersionUpgrade):
			c.log.Info("RTR reconnecting to upgrade protocol version", "protocol_version", c.negotiatedVersion)
			retryDelay = 0
		case retryNow:
			// A negotiation step, not a failure: try the lower version now.
			c.log.Info("RTR reconnecting at a lower protocol version", "error", err,
				"protocol_version", c.negotiatedVersion)
			retryDelay = 0
		case errors.Is(err, errCacheNotReady):
			c.log.Info("RTR cache not ready, reconnecting", "error", err, "retry_in", retryDelay,
				"protocol_version", c.negotiatedVersion)
		default:
			c.log.Error("RTR session failed, reconnecting", "error", err, "retry_in", retryDelay)
		}

		// Keep watching for expiry while disconnected: a cache that is
		// unreachable is exactly when the data goes stale.
		wait := time.NewTimer(retryDelay)
	backoff:
		for {
			select {
			case <-wait.C:
				break backoff
			case <-timerC(c.expireTimer):
				c.expireTimer = nil
				c.markExpired()
			case <-ctx.Done():
				wait.Stop()
				return
			}
		}
		retryDelay = min(max(retryDelay*2, c.retryMin), c.retryMax)
	}
}

// negotiateAfterSession updates the version the next session opens at from
// how this one ended, and reports whether the next should start at once (a
// negotiation step) rather than after the backoff.
func (c *Client) negotiateAfterSession(err error) (retryNow bool) {
	if c.sessionResponded {
		// The cache answered at this version, whatever it said: drops
		// before a response may lower the version again later.
		c.dropTrial, c.dropRetryUsed = false, false
	}
	switch {
	case errors.Is(err, errVersionDowngrade):
		return true
	case c.sessionResponded || c.pinned || !c.sessionDialed:
		return false
	}

	// The session connected and ended with no response to its first query.
	if c.dropTrial {
		// The lower version did no better: the drop was not about the
		// version. Back to the version that was in use, at the normal
		// backoff.
		c.dropTrial = false
		c.log.Warn("RTR session at the lower protocol version also ended without a response; going back",
			"protocol_version", c.protoVersion, "next_version", c.dropTrialFrom, "error", err)
		c.negotiatedVersion = c.dropTrialFrom
		return false
	}
	reason, _ := disconnectReason(context.Background(), err)
	if (reason != telemetry.DisconnectReasonEOF && reason != telemetry.DisconnectReasonReset) ||
		c.dropRetryUsed || c.protoVersion == 0 {
		return false
	}
	next := c.protoVersion - 1
	c.log.Warn("cache closed the connection before answering; retrying once at a lower RTR protocol version",
		"protocol_version", c.protoVersion, "next_version", next, "disconnect_reason", reason)
	c.tel.Record(telemetry.SessionEvent{
		Cache:            c.address,
		EventType:        telemetry.EventVersionDowngrade,
		ProtoVersion:     c.protoVersion,
		NextProtoVersion: &next,
		DowngradeReason:  telemetry.DowngradeReasonSessionDropped,
		DisconnectReason: string(reason),
	})
	c.dropTrial, c.dropTrialFrom, c.dropRetryUsed = true, c.protoVersion, true
	c.negotiatedVersion = next
	return true
}

// recordDisconnect records the end of a session that connected.
func (c *Client) recordDisconnect(ctx context.Context, err error) {
	reason, code := disconnectReason(ctx, err)
	ev := telemetry.SessionEvent{
		Cache:            c.address,
		EventType:        telemetry.EventDisconnected,
		DisconnectReason: string(reason),
		ErrorCode:        code,
		ProtoVersion:     c.protoVersion,
	}
	if err != nil && reason != telemetry.DisconnectReasonShutdown {
		ev.ErrorText = err.Error()
	}
	c.tel.Record(ev)
	if c.onDisconnect != nil {
		c.onDisconnect(reason)
	}
}

// disconnectReason classifies how a session ended: err is what runSession
// returned, ctx its context. code is the Error
// Report's, for DisconnectReasonErrorReport.
func disconnectReason(ctx context.Context, err error) (telemetry.DisconnectReason, *uint16) {
	var report *errorReportError
	var netErr net.Error
	switch {
	case ctx.Err() != nil || err == nil:
		return telemetry.DisconnectReasonShutdown, nil
	case errors.Is(err, errVersionUpgrade):
		return telemetry.DisconnectReasonVersionUpgrade, nil
	case errors.As(err, &report):
		code := report.code
		return telemetry.DisconnectReasonErrorReport, &code
	case errors.Is(err, errNoResponse), errors.Is(err, syscall.ETIMEDOUT),
		errors.As(err, &netErr) && netErr.Timeout():
		return telemetry.DisconnectReasonTimeout, nil
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return telemetry.DisconnectReasonEOF, nil
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return telemetry.DisconnectReasonReset, nil
	default:
		return telemetry.DisconnectReasonError, nil
	}
}

// dialer returns the dialer for RTR connections, with TCP keepalive on. TLS
// connections use it for their underlying TCP connection too.
func (c *Client) dialer() *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, KeepAliveConfig: rtrKeepAlive}
}

// dial connects to the cache over the configured transport. It also returns
// the underlying TCP connection, if there is one.
func (c *Client) dial(ctx context.Context) (net.Conn, *net.TCPConn, error) {
	switch c.transport {
	case "tls":
		// tls.DialWithDialer ignores DialContext's deadline, so we bound the
		// handshake via the dialer's own Timeout.
		tconn, err := tls.DialWithDialer(c.dialer(), "tcp", c.address, c.tlsCfg)
		if err != nil {
			return nil, nil, fmt.Errorf("connect (tls): %w", err)
		}
		// Reach through tls.Conn to the underlying TCP socket so we can apply
		// the same buffer tunings used on plaintext sessions.
		tc, _ := tconn.NetConn().(*net.TCPConn)
		return tconn, tc, nil
	default:
		pc, err := c.dialer().DialContext(ctx, "tcp", c.address)
		if err != nil {
			return nil, nil, fmt.Errorf("connect: %w", err)
		}
		tc, _ := pc.(*net.TCPConn)
		return pc, tc, nil
	}
}

// probeResult is what a version re-probe found.
type probeResult int

const (
	probeInconclusive probeResult = iota // no answer, or one that says nothing about the version
	probeSupported                       // the cache answered at the version
	probeUnsupported                     // Error Report code 4
)

// probeVersion opens a separate, short connection and sends a Reset Query at
// version, to learn whether the cache now supports it without disturbing the
// running session. It reads only the first reply.
func (c *Client) probeVersion(ctx context.Context, version uint8) (probeResult, string) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	conn, _, err := c.dial(ctx)
	if err != nil {
		return probeInconclusive, err.Error()
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(probeTimeout))
	if err := c.sendResetQuery(conn, version); err != nil {
		return probeInconclusive, err.Error()
	}
	v, pduType, code, payload, err := c.readPDU(bufio.NewReader(conn))
	switch {
	case err != nil:
		return probeInconclusive, err.Error()
	case pduType == PDUCacheResponse && v == version:
		return probeSupported, ""
	case pduType == PDUErrorReport && code == errCodeUnsupportedProtoVer:
		return probeUnsupported, c.parseErrorReport(payload)
	case pduType == PDUErrorReport:
		return probeInconclusive, fmt.Sprintf("error report code %d: %s", code, c.parseErrorReport(payload))
	default:
		return probeInconclusive, fmt.Sprintf("unexpected PDU type %d at version %d", pduType, v)
	}
}

// pduResult is one PDU, or the read error that ended the session.
type pduResult struct {
	version   uint8
	pduType   uint8
	sessionID uint16
	payload   []byte
	err       error
}

// readLoop reads PDUs into out until a read fails or stop is closed. It runs
// on its own goroutine so the session loop can wait on PDUs and its timers
// at once.
func (c *Client) readLoop(r *bufio.Reader, out chan<- pduResult, stop <-chan struct{}) {
	for {
		var res pduResult
		res.version, res.pduType, res.sessionID, res.payload, res.err = c.readPDU(r)
		select {
		case out <- res:
		case <-stop:
			return
		}
		if res.err != nil {
			return
		}
	}
}

// runSession handles a single RTR connection lifecycle.
//
// After the initial Reset Query it keeps the data current two ways: it sends
// a Serial Query when the cache sends a Serial Notify, and, since a cache
// need not notify, whenever the Refresh Interval from the last End of Data
// passes without one (RFC 8210 §6). A query that gets no response within
// the Retry Interval fails the session.
//
// Every session that connects ends with a disconnected telemetry event
// saying why.
func (c *Client) runSession(ctx context.Context) (err error) {
	c.protoVersion = c.negotiatedVersion
	c.vrpStage, c.aspaStage = nil, nil // an unfinished full sync's, discarded

	conn, tcpRaw, err := c.dial(ctx)
	if err != nil {
		return err
	}
	c.sessionDialed = true
	c.received.Store(0)
	defer conn.Close()
	defer func() { c.recordDisconnect(ctx, err) }()
	if c.connHook != nil {
		c.connHook(conn)
	}

	// Tune TCP buffers to handle large VRP table dumps
	if tcpRaw != nil && c.transport != "tls" {
		tcpRaw.SetNoDelay(true)
		tcpRaw.SetReadBuffer(4 * 1024 * 1024)
		tcpRaw.SetWriteBuffer(1 * 1024 * 1024)
	}

	c.log.Info("RTR connected", "transport", c.transport, "protocol_version", c.protoVersion)
	c.tel.Record(telemetry.SessionEvent{
		Cache:        c.address,
		EventType:    telemetry.EventConnected,
		ProtoVersion: c.protoVersion,
	})
	metrics.RTRSessionState.WithLabelValues(c.address).Set(1)
	defer metrics.RTRSessionState.WithLabelValues(c.address).Set(0)
	metrics.RTRVRPCount.WithLabelValues(c.address).Set(float64(c.vrpStore.OwnerCount(c.owner)))
	metrics.RTRASPACount.WithLabelValues(c.address).Set(float64(c.aspaStore.OwnerCount(c.owner)))
	metrics.RTRProtocolErrors.WithLabelValues(c.address, "7") // 0 until the first

	// Timers: refresh fires the next poll and is armed only after an End of
	// Data; response bounds the wait for an answer to the outstanding query
	// and is non-nil exactly while one is outstanding.
	//
	// reprobe, on a session below the configured version, fires the next
	// version re-probe; probed delivers its result.
	var refresh, response, reprobe *time.Timer
	probed := make(chan probeResult, 1)
	var probeDetail string
	defer func() {
		for _, t := range []*time.Timer{refresh, response, reprobe} {
			if t != nil {
				t.Stop()
			}
		}
	}()
	query := func(send func() error) error {
		if refresh != nil {
			refresh.Stop()
			refresh = nil
		}
		c.syncStart = time.Now()
		if err := send(); err != nil {
			return err
		}
		response = time.NewTimer(c.interval(c.retry))
		return nil
	}

	// Send Reset Query to get the full VRP set
	c.fullSyncPending = true
	c.fullReason = store.FullSyncReconnect
	if !c.havePrev {
		c.fullReason = store.FullSyncFirst
	}
	if err := query(func() error { return c.sendResetQuery(conn, c.protoVersion) }); err != nil {
		return fmt.Errorf("send reset query: %w", err)
	}

	// Buffered reader — critical for draining large VRP table dumps
	reader := bufio.NewReaderSize(conn, 4*1024*1024) // 4MB read buffer
	pdus := make(chan pduResult)
	stop := make(chan struct{})
	defer close(stop) // runs before conn.Close, which unblocks the reader
	go c.readLoop(reader, pdus, stop)

	established := false
	var notifiedSerial uint32
	notifyPending := false // a Serial Notify arrived while a query was outstanding

	for {
		var res pduResult
		select {
		case <-ctx.Done():
			return nil
		case <-timerC(c.expireTimer):
			c.expireTimer = nil
			c.markExpired()
			continue
		case <-timerC(refresh):
			refresh = nil
			c.log.Debug("refresh interval elapsed, polling cache", "serial", c.serial)
			if err := query(func() error { return c.sendSerialQuery(conn, c.sessionID, c.serial) }); err != nil {
				return fmt.Errorf("send serial query: %w", err)
			}
			continue
		case <-timerC(response):
			return fmt.Errorf("%w (%s)", errNoResponse, c.interval(c.retry))
		case <-timerC(reprobe):
			reprobe = nil
			c.log.Info("re-probing RTR protocol version", "version", c.configVersion,
				"current_version", c.protoVersion)
			go func() {
				r, detail := c.probeVersion(ctx, c.configVersion)
				probeDetail = detail
				probed <- r
			}()
			continue
		case r := <-probed:
			switch r {
			case probeSupported:
				c.log.Info("cache now supports the configured RTR protocol version; upgrading",
					"version", c.configVersion, "current_version", c.protoVersion)
				c.negotiatedVersion = c.configVersion
				c.downgradedAt = time.Time{}
				return errVersionUpgrade
			case probeUnsupported:
				c.downgradedAt = time.Now()
				c.log.Warn("cache still does not support the configured RTR protocol version; staying downgraded",
					"version", c.configVersion, "current_version", c.protoVersion,
					"next_reprobe_in", c.reprobeInterval, "error_text", probeDetail)
			default:
				c.log.Warn("RTR protocol version re-probe inconclusive; staying downgraded",
					"version", c.configVersion, "current_version", c.protoVersion,
					"next_reprobe_in", c.reprobeInterval, "detail", probeDetail)
			}
			reprobe = time.NewTimer(c.reprobeInterval)
			continue
		case res = <-pdus:
		}
		if res.err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read PDU: %w", res.err)
		}
		c.sessionResponded = true
		// The cache is answering; a large dump may take a while to arrive.
		if response != nil {
			response.Reset(c.interval(c.retry))
		}
		pduType, sessionID, payload := res.pduType, res.sessionID, res.payload

		switch pduType {
		case PDUCacheResponse:
			c.log.Debug("cache response", "session_id", sessionID)
			if !established {
				if c.pinned && res.version != c.protoVersion {
					c.log.Error("cache answered at another RTR protocol version than the pinned one",
						"protocol_version", c.protoVersion, "answered_version", res.version)
					return fmt.Errorf("cache answered at RTR protocol version %d, pinned to %d", res.version, c.protoVersion)
				}
				established = true
				c.sessionEstablished(res.version)
				if c.protoVersion < c.configVersion {
					if c.downgradedAt.IsZero() {
						c.downgradedAt = time.Now()
					}
					reprobe = time.NewTimer(max(0, time.Until(c.downgradedAt.Add(c.reprobeInterval))))
				}
			}
			// Reset per-sync counters at the start of each cache response so
			// the EndOfData telemetry reflects only this sync's deltas.
			c.vrpAnnounced, c.vrpWithdrawn = 0, 0
			c.aspaAnnounced, c.aspaWithdrawn = 0, 0
			c.vrpNet, c.aspaNet = make(map[types.VRP]int8), make(map[uint32]int8)
			c.faults, c.faultFirst = nil, nil
			// A full sync rebuilds the stores (and sessionEstablished may
			// have cleared ASPA): only a full revalidation follows it.
			c.delta = store.NewDeltaRecorder(c.fullSyncPending)
			// A Reset Query's answer replaces this cache's data whole. It is
			// built aside and swapped in at End of Data (endOfData), so
			// lookups and counts keep the previous data until then, and a
			// session that ends first leaves it as it was.
			c.vrpStage, c.aspaStage = nil, nil
			c.aspaBefore = nil
			if c.fullSyncPending {
				c.vrpStage, c.aspaStage = store.NewVRPStage(), store.NewASPAStage()
			} else {
				c.aspaBefore = make(map[uint32]aspaBefore)
			}

		case PDUIPv4Prefix:
			vrp, withdraw, err := c.parseIPv4Prefix(payload)
			if err != nil {
				c.fault(errCodeCorruptData, fmt.Sprintf("IPv4 Prefix PDU (%v)", err))
				continue
			}
			c.applyVRP(vrp, withdraw)

		case PDUIPv6Prefix:
			vrp, withdraw, err := c.parseIPv6Prefix(payload)
			if err != nil {
				c.fault(errCodeCorruptData, fmt.Sprintf("IPv6 Prefix PDU (%v)", err))
				continue
			}
			c.applyVRP(vrp, withdraw)

		case PDUASPA:
			customerASN, providerASNs, withdraw, err := c.parseASPAPDU(sessionID, payload)
			if err != nil {
				c.fault(errCodeCorruptData, fmt.Sprintf("ASPA PDU (%v)", err))
				continue
			}
			// 8210bis §5.12: an announcement for a Customer ASN this cache
			// already announced replaces its provider set (not a duplicate
			// announcement); a withdrawal removes the whole record, whatever
			// providers it lists (it should list none).
			// Unlike a VRP, an ASPA record has no count: a legitimate cache
			// replaces a provider set by announcing it again. So an
			// announcement then a withdrawal of the same customer in one
			// delta is no fault: the record is removed, as the stream says.
			// A withdrawal of a customer this cache has no record for is
			// code 6.
			var changed, replaced bool
			known := true
			if c.aspaBefore != nil {
				if _, seen := c.aspaBefore[customerASN]; !seen {
					c.aspaBefore[customerASN] = aspaBefore{
						c.aspaStore.ASPAOwnerRecord(c.owner, customerASN), c.aspaStore.ASPAUnion(customerASN)}
				}
			}
			switch {
			case c.aspaStage != nil && withdraw:
				known = c.aspaStage.Withdraw(customerASN)
			case c.aspaStage != nil:
				c.aspaStage.Announce(customerASN, providerASNs)
			case withdraw:
				changed, known = c.aspaStore.Withdraw(c.owner, customerASN)
				if known {
					netChange(c.aspaNet, customerASN, -1)
				}
			default:
				changed, replaced = c.aspaStore.Announce(c.owner, customerASN, providerASNs)
				if !replaced { // a provider-set replacement is no net change
					netChange(c.aspaNet, customerASN, +1)
				}
			}
			if withdraw {
				c.aspaWithdrawn++
			} else {
				c.aspaAnnounced++
			}
			if !known {
				c.fault(errCodeWithdrawalUnknown, fmt.Sprintf("ASPA customer AS%d", customerASN))
			}
			if changed {
				c.recorder().ASPA(customerASN)
			}

		case PDUEndOfData:
			eod, err := c.parseEndOfData(res.version, payload)
			if err != nil {
				c.log.Error("bad end-of-data PDU", "error", err)
				continue
			}
			if response != nil {
				response.Stop()
				response = nil
			}
			faults := c.endOfData(sessionID, eod)
			c.sessionSynced = true
			c.hasReset = true

			// The sync had PDUs in error: resync on the same session, without
			// dropping it or flushing (healResync).
			if len(faults) > 0 && c.healResync(faults) {
				notifyPending = false
				if err := query(func() error { return c.sendResetQuery(conn, c.protoVersion) }); err != nil {
					return fmt.Errorf("send reset query to resync: %w", err)
				}
				continue
			}

			// A notify for a serial this sync did not reach: ask again now.
			if notifyPending && notifiedSerial != c.serial {
				notifyPending = false
				if err := query(func() error { return c.sendSerialQuery(conn, c.sessionID, c.serial) }); err != nil {
					return fmt.Errorf("send serial query: %w", err)
				}
				continue
			}
			notifyPending = false
			refresh = time.NewTimer(c.interval(c.refresh))

		case PDUSerialNotify:
			if len(payload) < 4 {
				continue
			}
			serial := binary.BigEndian.Uint32(payload[0:4])
			c.log.Debug("serial notify", "serial", serial)
			if response != nil {
				// A query is already outstanding; its End of Data may or
				// may not reach this serial.
				notifiedSerial, notifyPending = serial, true
				continue
			}
			if !c.haveSerial || serial == c.serial {
				continue
			}
			if err := query(func() error { return c.sendSerialQuery(conn, c.sessionID, c.serial) }); err != nil {
				return fmt.Errorf("send serial query: %w", err)
			}

		case PDUCacheReset:
			c.log.Warn("cache reset received, performing full sync")
			c.tel.Record(telemetry.SessionEvent{
				Cache:        c.address,
				EventType:    telemetry.EventReset,
				ResetReason:  telemetry.ResetReasonCacheResetPDU,
				ProtoVersion: c.protoVersion,
			})
			c.fullSyncPending = true
			c.fullReason = store.FullSyncCacheReset
			if err := query(func() error { return c.sendResetQuery(conn, c.protoVersion) }); err != nil {
				return fmt.Errorf("send reset query after cache reset: %w", err)
			}

		case PDUErrorReport:
			return c.errorReport(res.version, sessionID, payload, established)

		default:
			c.log.Debug("unknown RTR PDU type", "type", pduType)
		}
		switch pduType {
		case PDUIPv4Prefix, PDUIPv6Prefix, PDUASPA:
			c.received.Add(1)
		}
		if c.pduHook != nil {
			c.pduHook(pduType)
		}
	}
}

// sessionEstablished records the protocol version the cache answered at,
// which the rest of the session (and the next) uses.
func (c *Client) sessionEstablished(version uint8) {
	if version < c.protoVersion {
		// The cache answered at a version below the one asked for.
		c.protoVersion = version
		c.negotiatedVersion = version
	}
	c.sessionVersion.Store(uint32(c.protoVersion))
	c.log.Info("RTR session established", "transport", c.transport, "protocol_version", c.protoVersion,
		"configured_version", c.configVersion, "pinned", c.pinned)
	metrics.RTRProtocolVersion.WithLabelValues(c.address).Set(float64(c.protoVersion))
	if c.protoVersion < 2 {
		// ASPA records exist only from version 2. Drop any left from an
		// earlier version 2 session rather than validate against them
		// indefinitely.
		c.aspaStore.ClearOwner(c.owner)
		metrics.RTRASPACount.WithLabelValues(c.address).Set(0)
		c.log.Warn("RTR session below protocol version 2: ASPA validation is unavailable",
			"protocol_version", c.protoVersion)
	}
	if c.onEstablished != nil {
		c.onEstablished(c.protoVersion)
	}
}

// endOfData completes a sync: it records the cache's serial and timing,
// updates metrics and telemetry, re-arms the expiry timer and, if the data
// changed, notifies the update callback.
func (c *Client) endOfData(sessionID uint16, eod endOfData) (faults map[uint16]int) {
	var vrpAdded, vrpRemoved, aspaAdded, aspaRemoved int
	var changes store.Changes
	if c.vrpStage != nil {
		// A full sync: its data replaces this cache's, whole, now. Its net
		// change is against the data it replaces.
		before := c.aspaStore.OwnerCount(c.owner)
		c.vrpStore.ReplaceOwnerChanges(c.owner, c.vrpStage, c.impactItems, &changes)
		c.aspaStore.ReplaceOwnerChanges(c.owner, c.aspaStage, c.impactItems, &changes)
		vrpAdded, vrpRemoved = changes.VRPAdded, changes.VRPRemoved
		aspaAdded, aspaRemoved = changes.ASPAAdded, changes.ASPARemoved
		if after := c.aspaStore.OwnerCount(c.owner); after-before != aspaAdded-aspaRemoved {
			// Can't happen: the store's count and the changes disagree.
			c.log.Error("ASPA full sync net change does not match the store", "before", before, "after", after,
				"added", aspaAdded, "removed", aspaRemoved)
		}
		c.vrpStage, c.aspaStage = nil, nil
	} else {
		vrpAdded, vrpRemoved = netCounts(c.vrpNet)
		aspaAdded, aspaRemoved = netCounts(c.aspaNet)
		c.incrementalChanges(&changes)
	}
	c.vrpNet, c.aspaNet, c.aspaBefore = nil, nil, nil
	serialChanged := !c.haveSerial || eod.serial != c.serial
	applied := c.vrpAnnounced + c.vrpWithdrawn + c.aspaAnnounced + c.aspaWithdrawn
	dataChanged := c.fullSyncPending || serialChanged || applied > 0
	delta := c.recorder()
	if c.fullSyncPending || (c.haveSerial && sessionID != c.sessionID) {
		delta.MarkFull()
	}
	c.delta = nil
	upd := &store.Update{
		Cause: store.UpdateCauseRTR, CacheID: c.CacheID(), Owner: c.owner,
		SessionID: sessionID, SerialTo: eod.serial, SyncType: string(telemetry.SyncTypeIncremental),
		ProtocolVersion: c.protoVersion, FingerprintFrom: c.prevFP,
		VRPTotalBefore: c.prevVRPs, ASPATotalBefore: c.prevASPAs, Changes: changes,
	}
	if c.haveSerial {
		prevSession, prevSerial := c.sessionID, c.serial
		upd.PreviousSessionID, upd.SerialFrom = &prevSession, &prevSerial
	}
	if c.fullSyncPending {
		upd.SyncType, upd.FullSyncReason = string(telemetry.SyncTypeFull), c.fullReason
	}
	c.sessionID, c.serial, c.haveSerial = sessionID, eod.serial, true
	c.lastSerial.Store(eod.serial)
	c.lastSession.Store(uint32(sessionID))
	c.refresh, c.retry, c.expire = eod.refresh, eod.retry, eod.expire
	if c.expireOverride != 0 {
		c.expire = c.expireOverride
	}

	c.vrpStore.SetSerial(eod.serial, sessionID)
	if dataChanged {
		c.vrpStore.RebuildIndex()
	}

	faults = c.reportFaults()

	// Emit sync telemetry before clearing fullSyncPending, which
	// distinguishes a full (Reset Query) from an incremental sync.
	now := time.Now()
	syncType := telemetry.SyncTypeIncremental
	if c.fullSyncPending {
		syncType = telemetry.SyncTypeFull
	}
	ev := telemetry.SessionEvent{
		Timestamp:     now,
		Cache:         c.address,
		EventType:     telemetry.EventSync,
		Serial:        eod.serial,
		SerialChanged: &serialChanged,
		VRPTotal:      int(c.vrpStore.OwnerCount(c.owner)),
		VRPAnnounced:  c.vrpAnnounced,
		VRPWithdrawn:  c.vrpWithdrawn,
		VRPAdded:      vrpAdded,
		VRPRemoved:    vrpRemoved,
		ASPATotal:     c.aspaStore.OwnerCount(c.owner),
		ASPAAnnounced: c.aspaAnnounced,
		ASPAWithdrawn: c.aspaWithdrawn,
		ASPAAdded:     aspaAdded,
		ASPARemoved:   aspaRemoved,
		SyncDuration:  now.Sub(c.syncStart),
		SyncType:      syncType,
		ProtoVersion:  c.protoVersion,
		// The set as of this End of Data, whatever the sync's type:
		// staleness and regression detection compare sets, not serials.
		DataFingerprint: c.DataFingerprint().String(),
		SessionID:       &sessionID,
		UpdateID:        store.UpdateID(c.CacheID(), sessionID, eod.serial, ""),
	}
	if !c.lastSyncTime.IsZero() {
		ev.IntervalSince = now.Sub(c.lastSyncTime)
	}
	c.tel.Record(ev)
	if c.onSyncEvent != nil {
		ev.Timestamp = ev.Timestamp.UTC()
		ev.SchemaVersion = telemetry.NDJSONSchemaVersion
		c.onSyncEvent(ev)
	}
	c.lastSyncTime = now
	c.fullSyncPending = false
	upd.EndOfDataAt = now.UTC()
	upd.FingerprintTo = ev.DataFingerprint
	upd.VRPTotalAfter, upd.ASPATotalAfter = ev.VRPTotal, ev.ASPATotal
	c.havePrev, c.prevFP, c.prevVRPs, c.prevASPAs = true, ev.DataFingerprint, ev.VRPTotal, ev.ASPATotal

	metrics.RTRVRPCount.WithLabelValues(c.address).Set(float64(c.vrpStore.OwnerCount(c.owner)))
	metrics.RTRASPACount.WithLabelValues(c.address).Set(float64(c.aspaStore.OwnerCount(c.owner)))
	metrics.RTRLastSync.WithLabelValues(c.address).Set(float64(now.Unix()))
	if serialChanged {
		metrics.RTRLastSerialChange.WithLabelValues(c.address).Set(float64(now.Unix()))
		c.lastSerialChange.Store(now.UnixNano())
	}

	if c.expired {
		c.log.Info("RTR data current again", "serial", eod.serial)
	}
	c.expired = false
	metrics.RTRDataExpired.WithLabelValues(c.address).Set(0)
	if c.expireTimer != nil {
		c.expireTimer.Stop()
	}
	c.expireTimer = time.NewTimer(c.interval(c.expire))

	c.log.Info("RTR sync complete",
		"vrp_count", c.vrpStore.OwnerCount(c.owner),
		"aspa_count", c.aspaStore.OwnerCount(c.owner),
		"serial", eod.serial,
		"serial_changed", serialChanged,
		"session_id", sessionID,
		"refresh", eod.refresh, "retry", eod.retry, "expire", eod.expire,
		"expire_effective", c.expire,
	)
	// Update before sync: whoever sees the sync recorded can rely on the
	// update (in raven serve, the revalidation request) having been made.
	if dataChanged && c.onUpdate != nil {
		d := delta.Delta()
		d.Update = upd
		c.onUpdate(d)
	}
	if c.onSync != nil {
		c.onSync()
	}
	c.readyOnce.Do(func() { close(c.ready) })
	return faults
}

// markExpired flags the cache's data as expired: no sync has completed within
// its Expire Interval. The data is kept; validation goes on using it.
func (c *Client) markExpired() {
	if c.expired {
		return
	}
	c.expired = true
	metrics.RTRDataExpired.WithLabelValues(c.address).Set(1)
	c.log.Error("RTR data expired: no sync with the cache completed within its expire interval; still validating with the last data received",
		"expire_interval", c.interval(c.expire), "last_sync", c.lastSyncTime, "serial", c.serial)
}

// errorReport handles an Error Report from the cache, which ends the session,
// and returns the error to end it with. established says whether the
// session had received a Cache Response before it.
//
// Code 4 (Unsupported Protocol Version) before the session is established
// is version negotiation: the client steps down one version, whatever
// version the Error Report itself carries, and records an informational
// version_downgrade event, not an error. Code 4 on
// an established session, at version 0 or at a pinned version is a fault
// and recorded as an error. Code 2 (No Data Available) never changes the
// version.
func (c *Client) errorReport(version uint8, code uint16, payload []byte, established bool) error {
	errMsg := c.parseErrorReport(payload)
	canFallBack := code == errCodeUnsupportedProtoVer && !c.pinned && c.protoVersion > 0
	var next uint8
	if canFallBack {
		// One version down, whatever version the Error Report carries: some
		// caches stamp it 0 although they speak 1 (#112). A cache that speaks
		// only 0 rejects 1 in turn, one reconnect later.
		next = c.protoVersion - 1
	}
	negotiating := canFallBack && !established

	ev := telemetry.SessionEvent{
		Cache:        c.address,
		EventType:    telemetry.EventError,
		ErrorText:    errMsg,
		ErrorCode:    &code,
		ProtoVersion: c.protoVersion,
	}
	switch {
	case code == errCodeNoDataAvailable:
		ev.EventType = telemetry.EventCacheNotReady
	case negotiating:
		ev.EventType = telemetry.EventVersionDowngrade
		ev.NextProtoVersion = &next
		ev.DowngradeReason = telemetry.DowngradeReasonUnsupportedVersion
	}
	c.tel.Record(ev)

	wrap := func(err error) error { return &errorReportError{code: code, err: err} }
	switch {
	case code == errCodeNoDataAvailable:
		// Not a version problem: the cache is still building its data
		// (Routinator sends "Running initial validation" at startup).
		// Retry later, at the same version.
		return wrap(fmt.Errorf("%w (%s)", errCacheNotReady, errMsg))

	case code == errCodeUnsupportedProtoVer && c.pinned:
		c.log.Error("cache rejected the pinned RTR protocol version; retrying at the same version",
			"protocol_version", c.protoVersion, "error_text", errMsg)
		return wrap(fmt.Errorf("cache does not support the pinned RTR protocol version %d: %s", c.protoVersion, errMsg))

	case code == errCodeUnsupportedProtoVer && c.protoVersion == 0:
		c.log.Error("cache rejected RTR protocol version 0", "error_text", errMsg)
		return wrap(fmt.Errorf("cache does not support RTR protocol version 0: %s", errMsg))

	case code == errCodeUnsupportedProtoVer:
		c.log.Warn("cache does not support this RTR protocol version, downgrading",
			"protocol_version", c.protoVersion, "next_version", next, "report_version", version, "error_text", errMsg,
			"established", established, "reprobe_in", c.reprobeInterval)
		c.negotiatedVersion = next
		c.downgradedAt = time.Now()
		err := fmt.Errorf("cache does not support RTR protocol version %d (retrying at %d): %s", c.protoVersion, next, errMsg)
		if negotiating {
			err = fmt.Errorf("%w: %w", errVersionDowngrade, err)
		}
		return wrap(err)

	default:
		c.log.Error("RTR error report from cache", "code", code, "error_text", errMsg)
		return wrap(fmt.Errorf("cache sent error report (code %d): %s", code, errMsg))
	}
}

// interval converts an End of Data interval to a duration.
func (c *Client) interval(seconds uint32) time.Duration {
	return time.Duration(seconds) * c.unit
}

// timerC returns t's channel, or nil (never ready) for no timer.
func timerC(t *time.Timer) <-chan time.Time {
	if t == nil {
		return nil
	}
	return t.C
}

// readPDU reads a single RTR PDU from the connection.
func (c *Client) readPDU(r *bufio.Reader) (version, pduType uint8, sessionID uint16, payload []byte, err error) {
	hdr := make([]byte, rtrHeaderLen)
	if _, err = io.ReadFull(r, hdr); err != nil {
		return 0, 0, 0, nil, err
	}
	version = hdr[0]
	pduType = hdr[1]
	sessionID = binary.BigEndian.Uint16(hdr[2:4])
	length := binary.BigEndian.Uint32(hdr[4:8])
	if length < rtrHeaderLen {
		return version, pduType, sessionID, nil, fmt.Errorf("PDU length %d < header size", length)
	}
	if length > maxPDULen {
		// The stream cannot be resynchronised past a PDU we will not read,
		// so the error ends the session, as a short length does.
		return version, pduType, sessionID, nil, fmt.Errorf("PDU length %d > maximum %d", length, maxPDULen)
	}
	payloadLen := int(length) - rtrHeaderLen
	if payloadLen > 0 {
		payload = make([]byte, payloadLen)
		if _, err = io.ReadFull(r, payload); err != nil {
			return version, pduType, sessionID, nil, err
		}
	}
	return version, pduType, sessionID, payload, nil
}

// parseASPAPDU parses an ASPA PDU (type 11) from RTR v2.
// Format per draft-ietf-sidrops-8210bis:
//
//	Flags (1) | AFI Flags (1) | Customer ASN (4) | Provider AS Count (2) | Provider ASNs (4 each)
func (c *Client) parseASPAPDU(sessionID uint16, data []byte) (customerASN uint32, providerASNs []uint32, withdraw bool, err error) {
	flags := uint8(sessionID >> 8)
	withdraw = flags&0x01 == 0

	if len(data) < 4 {
		return 0, nil, false, fmt.Errorf("ASPA PDU too short: %d", len(data))
	}
	customerASN = binary.BigEndian.Uint32(data[0:4])

	// No explicit provider count — derive from remaining payload length
	remaining := len(data) - 4
	if remaining%4 != 0 {
		return 0, nil, false, fmt.Errorf("ASPA PDU malformed: %d extra bytes after customerASN", remaining)
	}
	providerCount := remaining / 4
	providerASNs = make([]uint32, providerCount)
	for i := 0; i < providerCount; i++ {
		providerASNs[i] = binary.BigEndian.Uint32(data[4+i*4 : 8+i*4])
	}
	return customerASN, providerASNs, withdraw, nil
}

// sendResetQuery sends an RTR Reset Query PDU at the given version.
func (c *Client) sendResetQuery(conn net.Conn, version uint8) error {
	pdu := make([]byte, 8)
	pdu[0] = version
	pdu[1] = PDUResetQuery
	// session_id = 0
	binary.BigEndian.PutUint32(pdu[4:8], 8) // length = 8
	_, err := conn.Write(pdu)
	return err
}

// sendSerialQuery sends an RTR Serial Query PDU.
func (c *Client) sendSerialQuery(conn net.Conn, sessionID uint16, serial uint32) error {
	pdu := make([]byte, 12)
	pdu[0] = c.protoVersion
	pdu[1] = PDUSerialQuery
	binary.BigEndian.PutUint16(pdu[2:4], sessionID)
	binary.BigEndian.PutUint32(pdu[4:8], 12) // length = 12
	binary.BigEndian.PutUint32(pdu[8:12], serial)
	_, err := conn.Write(pdu)
	return err
}

// parseIPv4Prefix parses an IPv4 Prefix PDU payload.
// Returns the VRP and whether this is a withdrawal (flags bit 0 = 0).
func (c *Client) parseIPv4Prefix(data []byte) (types.VRP, bool, error) {
	// IPv4 Prefix PDU payload (after header):
	// flags(1) + prefixLen(1) + maxLen(1) + zero(1) + prefix(4) + ASN(4)
	if len(data) < 12 {
		return types.VRP{}, false, fmt.Errorf("IPv4 prefix PDU too short: %d", len(data))
	}

	flags := data[0]
	prefixLen := int(data[1])
	maxLen := data[2]
	if prefixLen > 32 {
		return types.VRP{}, false, fmt.Errorf("invalid prefix length %d: maximum is 32", prefixLen)
	}
	if int(maxLen) < prefixLen || maxLen > 32 {
		return types.VRP{}, false, fmt.Errorf("invalid max length %d for prefix length %d", maxLen, prefixLen)
	}
	// data[3] is zero/reserved

	addr, ok := netip.AddrFromSlice(data[4:8])
	if !ok {
		return types.VRP{}, false, fmt.Errorf("invalid IPv4 address")
	}
	prefix := netip.PrefixFrom(addr, prefixLen)
	asn := binary.BigEndian.Uint32(data[8:12])

	withdraw := flags&0x01 == 0 // flags bit 0: 1=announce, 0=withdraw

	return types.VRP{
		Prefix:    prefix,
		ASN:       asn,
		MaxLength: maxLen,
	}, withdraw, nil
}

// parseIPv6Prefix parses an IPv6 Prefix PDU payload.
func (c *Client) parseIPv6Prefix(data []byte) (types.VRP, bool, error) {
	// IPv6 Prefix PDU payload (after header):
	// flags(1) + prefixLen(1) + maxLen(1) + zero(1) + prefix(16) + ASN(4)
	if len(data) < 24 {
		return types.VRP{}, false, fmt.Errorf("IPv6 prefix PDU too short: %d", len(data))
	}

	flags := data[0]
	prefixLen := int(data[1])
	maxLen := data[2]
	if prefixLen > 128 {
		return types.VRP{}, false, fmt.Errorf("invalid prefix length %d: maximum is 128", prefixLen)
	}
	if int(maxLen) < prefixLen || maxLen > 128 {
		return types.VRP{}, false, fmt.Errorf("invalid max length %d for prefix length %d", maxLen, prefixLen)
	}

	addr, ok := netip.AddrFromSlice(data[4:20])
	if !ok {
		return types.VRP{}, false, fmt.Errorf("invalid IPv6 address")
	}
	prefix := netip.PrefixFrom(addr, prefixLen)
	asn := binary.BigEndian.Uint32(data[20:24])

	withdraw := flags&0x01 == 0

	return types.VRP{
		Prefix:    prefix,
		ASN:       asn,
		MaxLength: maxLen,
	}, withdraw, nil
}

// endOfData is an End of Data PDU's serial and timing parameters, in seconds.
type endOfData struct {
	serial                 uint32
	refresh, retry, expire uint32
}

// parseEndOfData parses an End of Data PDU payload. Version 0 carries only
// the serial; versions 1 and 2 add the Refresh, Retry and Expire Intervals
// (RFC 8210 §5.8). Absent intervals (version 0) take the RFC defaults; an
// out-of-range interval is clamped to the nearest bound of its §6 range, so
// a Refresh Interval of 0 ("refresh now") becomes 1 second, not the default.
func (c *Client) parseEndOfData(version uint8, data []byte) (endOfData, error) {
	if len(data) < 4 {
		return endOfData{}, fmt.Errorf("end-of-data PDU too short: %d", len(data))
	}
	eod := endOfData{
		serial:  binary.BigEndian.Uint32(data[0:4]),
		refresh: defaultRefresh,
		retry:   defaultRetry,
		expire:  defaultExpire,
	}
	if version == 0 || len(data) < 16 {
		return eod, nil
	}
	field := func(name string, v uint32, valid [2]uint32) uint32 {
		clamped := min(max(v, valid[0]), valid[1])
		if clamped != v {
			c.log.Warn("cache sent an out-of-range End of Data interval; clamped",
				"interval", name, "value", v, "clamped", clamped)
		}
		return clamped
	}
	eod.refresh = field("refresh", binary.BigEndian.Uint32(data[4:8]), refreshRange)
	eod.retry = field("retry", binary.BigEndian.Uint32(data[8:12]), retryRange)
	eod.expire = field("expire", binary.BigEndian.Uint32(data[12:16]), expireRange)
	return eod, nil
}

// parseErrorReport extracts the error text from an RTR Error Report PDU.
func (c *Client) parseErrorReport(data []byte) string {
	// Error Report payload:
	// Length of Encapsulated PDU (4 bytes)
	// Encapsulated PDU (variable)
	// Length of Error Text (4 bytes)
	// Error Text (variable)
	if len(data) < 4 {
		return "(empty error report)"
	}

	encapLen := binary.BigEndian.Uint32(data[0:4])
	offset := 4 + int(encapLen)

	if offset+4 > len(data) {
		return "(no error text)"
	}

	textLen := binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4

	if offset+int(textLen) > len(data) {
		return "(error text truncated)"
	}

	return string(data[offset : offset+int(textLen)])
}

// applyVRP applies one IPv4 or IPv6 Prefix PDU: to the stage in a full
// sync, to the VRP store otherwise.
//
// The cache holds each VRP with a count: announcements less withdrawals,
// never below 0. An announcement of a VRP it already holds is a Duplicate
// Announcement (RFC 8210 §5.6, error code 7) and a withdrawal of one it does
// not hold a Withdrawal of Unknown Record (code 6). RFC 8210 §12 makes both
// fatal: drop the session (and, in draft-ietf-sidrops-8210bis, flush the
// cache's data). RAVEN deviates: a monitor must not flush its data on a
// cache bug. Fort 1.7.0 announces records the router holds and withdraws
// them in the same answer (NICMx/FORT-validator#204), meaning no change; a
// router that ignores the announcement and applies the withdrawal loses
// valid VRPs. With the count the VRP stays held, as the cache meant, the
// faults are reported (reportFaults), and a Reset Query on the same session
// (healResync) replaces the data with the cache's own at its End of Data.
func (c *Client) applyVRP(vrp types.VRP, withdraw bool) {
	if withdraw {
		c.vrpWithdrawn++
	} else {
		c.vrpAnnounced++
	}
	switch {
	case c.vrpStage != nil && withdraw:
		if !c.vrpStage.Withdraw(vrp) {
			c.fault(errCodeWithdrawalUnknown, vrpText(vrp))
		}
	case c.vrpStage != nil:
		if !c.vrpStage.Announce(vrp) {
			c.fault(errCodeDuplicateAnnouncement, vrpText(vrp))
		}
	case withdraw:
		known, released := c.vrpStore.RemoveVRPFrom(c.owner, vrp)
		if !known {
			c.fault(errCodeWithdrawalUnknown, vrpText(vrp))
		}
		if released {
			c.recorder().VRP(vrp, true)
			netChange(c.vrpNet, vrp, -1)
		}
	default:
		if c.vrpStore.AddVRPFrom(c.owner, vrp) {
			c.recorder().VRP(vrp, false)
			netChange(c.vrpNet, vrp, +1)
		} else {
			c.fault(errCodeDuplicateAnnouncement, vrpText(vrp))
		}
	}
}

// incrementalChanges fills ch with what an incremental sync changed in this
// cache's own records, at its End of Data (store.Changes): the VRPs from the
// sync's net change, and the ASPA customers it touched, each compared with
// its record and the union before the sync's first change to it.
func (c *Client) incrementalChanges(ch *store.Changes) {
	if c.vrpStore != nil && c.vrpNet != nil {
		c.vrpStore.IncrementalVRPChanges(c.owner, c.vrpNet, c.impactItems, ch)
	}
	if c.aspaStore == nil || len(c.aspaBefore) == 0 {
		return
	}
	custs := make([]uint32, 0, len(c.aspaBefore))
	for cust := range c.aspaBefore {
		custs = append(custs, cust)
	}
	slices.Sort(custs)
	for _, cust := range custs {
		b := c.aspaBefore[cust]
		x, ok := store.NewASPAChange(cust, b.own, c.aspaStore.ASPAOwnerRecord(c.owner, cust))
		if !ok {
			continue // announced and withdrawn again, or the same set again
		}
		ch.AddASPA(c.impactItems, x)
		if slices.Equal(b.union, c.aspaStore.ASPAUnion(cust)) {
			ch.AddMaskedASPA(c.impactItems, cust, c.aspaStore.ASPAHolders(cust, c.owner))
		}
	}
}

// netChange records that an incremental sync made this cache hold (d +1)
// or stop holding (d -1) record k. A record the sync both adds and removes
// nets out at 0 and is dropped.
func netChange[K comparable](m map[K]int8, k K, d int8) {
	if m == nil {
		return
	}
	if n := m[k] + d; n == 0 {
		delete(m, k)
	} else {
		m[k] = n
	}
}

// netCounts returns how many records of an incremental sync's net change
// the cache came to hold, and how many it stopped holding.
func netCounts[K comparable](m map[K]int8) (added, removed int) {
	for _, n := range m {
		if n > 0 {
			added++
		} else {
			removed++
		}
	}
	return added, removed
}

func vrpText(v types.VRP) string {
	return fmt.Sprintf("%s max-length %d AS%d", v.Prefix, v.MaxLength, v.ASN)
}

// fault counts one PDU in error with RFC 8210 error code code; what
// describes its record.
func (c *Client) fault(code uint16, what string) {
	if c.faults == nil {
		c.faults, c.faultFirst = make(map[uint16]int), make(map[uint16]string)
	}
	if c.faults[code] == 0 {
		c.faultFirst[code] = what
	}
	c.faults[code]++
	metrics.RTRProtocolErrors.WithLabelValues(c.address, fmt.Sprint(code)).Inc()
}

// faultTexts describes each fault code, for error events.
var faultTexts = map[uint16]string{
	errCodeCorruptData:           "corrupt data: %d PDUs could not be parsed, first %s; skipped",
	errCodeWithdrawalUnknown:     "withdrawal of unknown record: %d records withdrawn that this cache did not hold, first %s; ignored",
	errCodeDuplicateAnnouncement: "duplicate announcement received: %d records announced again while this cache held them, first %s; counted",
}

// reportFaults records the sync's faults, one error event per code (origin
// client, with the count), and returns the counts by code; nil if none.
func (c *Client) reportFaults() map[uint16]int {
	faults := c.faults
	for _, code := range []uint16{errCodeCorruptData, errCodeWithdrawalUnknown, errCodeDuplicateAnnouncement} {
		n := faults[code]
		if n == 0 {
			continue
		}
		c.log.Warn("RTR cache sent PDUs in error", "error_code", code, "count", n, "first", c.faultFirst[code])
		c.tel.Record(telemetry.SessionEvent{
			Cache:        c.address,
			EventType:    telemetry.EventError,
			ErrorText:    fmt.Sprintf(faultTexts[code], n, c.faultFirst[code]),
			ErrorCode:    &code,
			ErrorOrigin:  telemetry.ErrorOriginClient,
			ErrorCount:   n,
			ProtoVersion: c.protoVersion,
		})
	}
	c.faults, c.faultFirst = nil, nil
	return faults
}

// healResync decides whether a sync with PDUs in error is followed by a
// self-healing resync: a Reset Query on the same session, whose full sync
// replaces this cache's data with its own at End of Data, with no drop and
// no flush first. At most one per healEvery per cache, so a cache whose
// every answer is in error is not asked for its whole data set on every
// poll. It reports whether to send the Reset Query, and if so marks the full
// sync.
func (c *Client) healResync(faults map[uint16]int) bool {
	now := c.now()
	if !c.lastHeal.IsZero() && now.Sub(c.lastHeal) < c.healEvery {
		c.log.Info("RTR cache sent PDUs in error; not resyncing yet: at most one self-healing resync per interval",
			"corrupt_pdus", faults[errCodeCorruptData],
			"duplicate_announcements", faults[errCodeDuplicateAnnouncement],
			"unknown_withdrawals", faults[errCodeWithdrawalUnknown],
			"interval", c.healEvery, "next_allowed", c.lastHeal.Add(c.healEvery))
		return false
	}
	c.lastHeal = now
	c.fullSyncPending = true
	c.fullReason = store.FullSyncSelfHeal
	c.log.Warn("RTR cache sent PDUs in error; resyncing with a Reset Query on the same session (its data stays in use until the resync's End of Data)",
		"corrupt_pdus", faults[errCodeCorruptData],
		"duplicate_announcements", faults[errCodeDuplicateAnnouncement],
		"unknown_withdrawals", faults[errCodeWithdrawalUnknown])
	return true
}
