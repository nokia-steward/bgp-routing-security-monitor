package events

import "github.com/nokia-steward/bgp-routing-security-monitor/internal/impact"

// impactPayloadTop is how many entries of each list an rtr_update_impact
// webhook carries.
const impactPayloadTop = 5

// impactPayload is an rtr_update_impact event's record in a webhook body:
// the record without its item lists, and its lists cut to impactPayloadTop,
// so a body stays small whatever the update. The full record is at
// /api/v1/rtr/impact?cache=...&serial=....
type impactPayload struct {
	UpdateID          string        `json:"update_id"`
	Cause             string        `json:"cause"`
	CacheID           string        `json:"cache_id"`
	SessionID         uint16        `json:"session_id"`
	PreviousSessionID *uint16       `json:"previous_session_id"`
	SessionChanged    bool          `json:"session_changed"`
	SerialFrom        *uint32       `json:"serial_from"`
	SerialTo          uint32        `json:"serial_to"`
	SyncType          *string       `json:"sync_type"`
	FullSyncReason    *string       `json:"full_sync_reason"`
	AnomalyWindow     string        `json:"anomaly_window"`
	Records           impactRecords `json:"records"`
	Masked            impactMasked  `json:"masked"`
	Impact            impact.Impact `json:"impact"`
}

type impactRecords struct {
	DataFingerprintFrom *string `json:"data_fingerprint_from"`
	DataFingerprintTo   string  `json:"data_fingerprint_to"`
	VRPAnnounced        int     `json:"vrp_announced"`
	VRPWithdrawn        int     `json:"vrp_withdrawn"`
	VRPTotalBefore      int     `json:"vrp_total_before"`
	VRPTotalAfter       int     `json:"vrp_total_after"`
	ASPAAdded           int     `json:"aspa_added"`
	ASPAChanged         int     `json:"aspa_changed"`
	ASPARemoved         int     `json:"aspa_removed"`
}

type impactMasked struct {
	CachesCompared          int `json:"caches_compared"`
	VRPWithdrawnStillHeld   int `json:"vrp_withdrawn_still_held"`
	VRPAnnouncedAlreadyHeld int `json:"vrp_announced_already_held"`
	ASPAMasked              int `json:"aspa_masked"`
}

func newImpactPayload(r *impact.Record) *impactPayload {
	im := r.Impact
	cut := func(n int) bool { return n > impactPayloadTop }
	if cut(len(im.TopVRPs)) || cut(len(im.ByPeer)) || cut(len(im.TopPrefixes)) || cut(len(im.TopOriginASNs)) {
		im.ListsTruncated = true
	}
	im.TopVRPs = im.TopVRPs[:min(len(im.TopVRPs), impactPayloadTop)]
	im.ByPeer = im.ByPeer[:min(len(im.ByPeer), impactPayloadTop)]
	im.TopPrefixes = im.TopPrefixes[:min(len(im.TopPrefixes), impactPayloadTop)]
	im.TopOriginASNs = im.TopOriginASNs[:min(len(im.TopOriginASNs), impactPayloadTop)]
	return &impactPayload{
		UpdateID: r.UpdateID, Cause: r.Cause, CacheID: r.CacheID, SessionID: r.SessionID,
		PreviousSessionID: r.PreviousSessionID, SessionChanged: r.SessionChanged,
		SerialFrom: r.SerialFrom, SerialTo: r.SerialTo, SyncType: r.SyncType, FullSyncReason: r.FullSyncReason,
		AnomalyWindow: r.AnomalyWindow,
		Records: impactRecords{
			DataFingerprintFrom: r.Records.DataFingerprintFrom, DataFingerprintTo: r.Records.DataFingerprintTo,
			VRPAnnounced: r.Records.VRP.Announced, VRPWithdrawn: r.Records.VRP.Withdrawn,
			VRPTotalBefore: r.Records.VRP.TotalBefore, VRPTotalAfter: r.Records.VRP.TotalAfter,
			ASPAAdded: r.Records.ASPA.Added, ASPAChanged: r.Records.ASPA.Changed, ASPARemoved: r.Records.ASPA.Removed,
		},
		Masked: impactMasked{CachesCompared: r.Masked.CachesCompared, VRPWithdrawnStillHeld: r.Masked.VRPWithdrawnStillHeld,
			VRPAnnouncedAlreadyHeld: r.Masked.VRPAnnouncedAlreadyHeld, ASPAMasked: r.Masked.ASPAMasked},
		Impact: im,
	}
}
