package store

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Delta describes how an RTR sync changed the VRP and ASPA stores, so only
// the routes it can affect need revalidating (ARCHITECTURE.md §2.2, the
// "dirty set").
//
// A Full delta carries no incremental information: the stores were rebuilt
// (Cache Reset, Reset Query, a new session, a session-ID change) rather than
// patched, and every route must be revalidated.
type Delta struct {
	Full bool

	// VRPs announced and withdrawn. A maxLength change arrives as a
	// withdrawal of the old VRP and an announcement of the new one.
	VRPAnnounced []types.VRP
	VRPWithdrawn []types.VRP

	// ASPACustomers are the customer ASNs whose ASPA record was added,
	// removed, or had its provider set changed. Sorted, no duplicates.
	ASPACustomers []uint32

	// Update is the RTR update the delta came from, for RTR update impact;
	// nil for one no update made. Merge drops it: a merged delta is many
	// updates' dirty set, and each update keeps its own delta.
	Update *Update
}

// Update causes.
const (
	// UpdateCauseRTR is an RTR update: an End of Data that brought a new
	// serial or ended a full sync.
	UpdateCauseRTR = "rtr_update"
	// UpdateCauseASPAAvailability is ASPA verification turning on or off:
	// the first sync at RTR version 2, or the last version 2 cache falling
	// back. It revalidates every route but brings no data of its own.
	UpdateCauseASPAAvailability = "aspa_availability"
	// UpdateCauseSnapshotRestore is a cache's first sync after its data was
	// restored from a snapshot: it replaces the restored (Unowned) data.
	UpdateCauseSnapshotRestore = "snapshot_restore"
)

// Full sync reasons: what made the client send a Reset Query.
const (
	FullSyncFirst      = "first_sync"  // the client's first session
	FullSyncReconnect  = "reconnect"   // a new connection after a session ended
	FullSyncCacheReset = "cache_reset" // the cache sent Cache Reset
	FullSyncSelfHeal   = "self_heal"   // the client resynced after PDUs in error
)

// Update is one RTR update as RTR update impact reports it: the cache and
// session, the serials, the kind of sync and why, the data's fingerprint and
// totals before and after, and what changed in the cache's own records.
type Update struct {
	Cause   string
	CacheID string
	// Owner is the cache's client's owner in the shared stores.
	Owner Owner
	// SessionID is the session of the End of Data. PreviousSessionID is
	// the session the cache's data was from before; nil for the client's
	// first sync.
	SessionID         uint16
	PreviousSessionID *uint16
	// SerialFrom is the serial of the data before (nil before the first
	// sync), in PreviousSessionID's session; SerialTo the End of Data's.
	SerialFrom *uint32
	SerialTo   uint32
	// SyncType is "incremental" or "full" (telemetry.SyncType); empty for a
	// cause other than UpdateCauseRTR.
	SyncType string
	// FullSyncReason is one of the FullSync* reasons, for a full sync.
	FullSyncReason  string
	ProtocolVersion uint8
	EndOfDataAt     time.Time
	// FingerprintFrom and FingerprintTo are the cache's data fingerprints
	// (Client.DataFingerprint) before and after; FingerprintFrom is empty
	// before the first sync.
	FingerprintFrom, FingerprintTo  string
	VRPTotalBefore, VRPTotalAfter   int
	ASPATotalBefore, ASPATotalAfter int
	// Changes is what changed in the cache's own records.
	Changes Changes
}

// SessionChanged reports whether the cache came back with another session
// ID than the data's before.
func (u *Update) SessionChanged() bool {
	return u.PreviousSessionID != nil && *u.PreviousSessionID != u.SessionID
}

// ID is the update's update_id: "<cache_id>/<session_id>/<serial>", with
// ":<cause>" appended for a cause other than an RTR update. The same RTR
// update has the same ID in raven serve and raven rtr monitor.
func (u *Update) ID() string {
	return UpdateID(u.CacheID, u.SessionID, u.SerialTo, u.Cause)
}

// UpdateID formats an update_id (see Update.ID).
func UpdateID(cacheID string, sessionID uint16, serial uint32, cause string) string {
	id := fmt.Sprintf("%s/%d/%d", cacheID, sessionID, serial)
	if cause != "" && cause != UpdateCauseRTR && cause != UpdateCauseSnapshotRestore {
		id += ":" + cause
	}
	return id
}

// FullDelta returns a delta that requires a full revalidation.
func FullDelta() *Delta { return &Delta{Full: true} }

// Empty reports whether the delta requires no revalidation at all.
func (d *Delta) Empty() bool {
	return d != nil && !d.Full && len(d.VRPAnnounced) == 0 && len(d.VRPWithdrawn) == 0 && len(d.ASPACustomers) == 0
}

// Merge folds o into d. Either being Full makes d Full, and a Full delta
// drops its incremental detail.
func (d *Delta) Merge(o *Delta) {
	if o == nil {
		return
	}
	if d.Full || o.Full {
		*d = Delta{Full: true}
		return
	}
	d.VRPAnnounced = append(d.VRPAnnounced, o.VRPAnnounced...)
	d.VRPWithdrawn = append(d.VRPWithdrawn, o.VRPWithdrawn...)
	if len(o.ASPACustomers) > 0 {
		d.ASPACustomers = append(d.ASPACustomers, o.ASPACustomers...)
		slices.Sort(d.ASPACustomers)
		d.ASPACustomers = slices.Compact(d.ASPACustomers)
	}
}

// VRPPrefixes returns the distinct prefixes of the delta's VRPs: the routes a
// changed VRP can affect are those at or more specific than its prefix.
func (d *Delta) VRPPrefixes() []netip.Prefix {
	seen := make(map[netip.Prefix]struct{}, len(d.VRPAnnounced)+len(d.VRPWithdrawn))
	out := make([]netip.Prefix, 0, len(seen))
	for _, list := range [][]types.VRP{d.VRPAnnounced, d.VRPWithdrawn} {
		for _, v := range list {
			p := v.Prefix.Masked()
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	return out
}

// DeltaRecorder accumulates one sync's changes into a Delta.
type DeltaRecorder struct {
	d    Delta
	aspa map[uint32]struct{}
}

// NewDeltaRecorder starts recording a sync; full marks it Full from the start.
func NewDeltaRecorder(full bool) *DeltaRecorder {
	return &DeltaRecorder{d: Delta{Full: full}, aspa: make(map[uint32]struct{})}
}

// MarkFull records that the stores were rebuilt rather than patched.
func (r *DeltaRecorder) MarkFull() { r.d.Full = true }

// VRP records an announced or withdrawn VRP.
func (r *DeltaRecorder) VRP(v types.VRP, withdrawn bool) {
	if r.d.Full {
		return
	}
	if withdrawn {
		r.d.VRPWithdrawn = append(r.d.VRPWithdrawn, v)
	} else {
		r.d.VRPAnnounced = append(r.d.VRPAnnounced, v)
	}
}

// ASPA records a customer ASN whose record changed.
func (r *DeltaRecorder) ASPA(customerASN uint32) {
	if !r.d.Full {
		r.aspa[customerASN] = struct{}{}
	}
}

// Delta returns the recorded delta.
func (r *DeltaRecorder) Delta() *Delta {
	d := r.d
	if d.Full {
		return &Delta{Full: true}
	}
	for asn := range r.aspa {
		d.ASPACustomers = append(d.ASPACustomers, asn)
	}
	slices.Sort(d.ASPACustomers)
	return &d
}
