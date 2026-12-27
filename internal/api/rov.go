package api

import (
	"net/http"
	"net/netip"
	"strconv"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/rov"
)

// ROVCheckResponse is the answer of /api/v1/rov: the RFC 6811 verdict for a
// prefix announced by an origin AS, against the VRP store as it is now.
type ROVCheckResponse struct {
	// Prefix is the prefix checked, with any host bits cleared, as
	// /api/v1/routes clears them for match=covering and match=longer:
	// which VRPs cover a prefix is about its network.
	Prefix    string `json:"prefix"`
	OriginASN uint32 `json:"origin_asn"`
	// State is the RFC 6811 verdict, as rov on a route: Valid, Invalid or
	// NotFound.
	State string `json:"state"`
	// Code is why, as rov_reason_code on a route: valid, not_found,
	// invalid_length, invalid_origin or invalid_as0.
	Code string `json:"code"`
	// Reason is the route's rov_reason for the same pair.
	Reason string `json:"reason"`
	// DecidingVRP is the VRP Reason names; omitted for NotFound.
	DecidingVRP *VRPResponse `json:"deciding_vrp,omitempty"`
	// CoveringVRPs is every VRP covering the prefix, shortest VRP prefix
	// first: never cut short, and [] when there are none.
	CoveringVRPs []ROVCheckVRP `json:"covering_vrps"`
}

// ROVCheckVRP is a VRP covering the checked prefix and how it relates to the
// pair: ASNMatch, it names the origin AS; LengthOK, the prefix is no longer
// than its maxLength. A VRP with both makes the pair valid.
type ROVCheckVRP struct {
	VRPResponse
	ASNMatch bool `json:"asn_match"`
	LengthOK bool `json:"length_ok"`
}

// handleROV answers GET /api/v1/rov?prefix=P&origin-asn=X: what ROV says of
// P announced by AS X, whether or not the table holds such a route. It
// validates a route with that prefix and an AS_PATH of just X through
// package rov, against the VRP store's covering VRPs for P, so the verdict
// is the one a route received with that origin would get. A private
// origin is not replaced (private-origin-as is a peer group's setting, and
// no peer is named here).
func (s *Server) handleROV(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.vrpStore == nil {
		http.Error(w, "rov needs raven serve's VRP store", http.StatusNotImplemented)
		return
	}
	q := r.URL.Query()
	pv := q.Get("prefix")
	if pv == "" {
		http.Error(w, "prefix is required", http.StatusBadRequest)
		return
	}
	prefix, err := netip.ParsePrefix(pv)
	if err != nil {
		http.Error(w, "invalid prefix: "+err.Error(), http.StatusBadRequest)
		return
	}
	prefix = prefix.Masked()
	av := q.Get("origin-asn")
	if av == "" {
		http.Error(w, "origin-asn is required", http.StatusBadRequest)
		return
	}
	asn, err := strconv.ParseUint(av, 10, 32)
	if err != nil {
		http.Error(w, "invalid ASN: "+err.Error(), http.StatusBadRequest)
		return
	}
	if asn == 0 {
		http.Error(w, "origin-asn must not be 0: AS0 originates nothing (RFC 7607)", http.StatusBadRequest)
		return
	}
	origin := uint32(asn)

	route := &types.Route{Prefix: prefix, ASPath: []uint32{origin}}
	covering := s.vrpStore.FindCovering(prefix) // one lookup: verdict and list agree
	res := rov.ValidateCovering(route, covering)
	ex := rov.ExplainCovering(route, covering)

	out := ROVCheckResponse{
		Prefix:       prefix.String(),
		OriginASN:    origin,
		State:        res.State.String(),
		Code:         res.Code.String(),
		Reason:       res.Reason,
		CoveringVRPs: make([]ROVCheckVRP, len(covering)),
	}
	if ex.HasDeciding {
		v := vrpResponse(ex.Deciding)
		out.DecidingVRP = &v
	}
	bits := prefix.Bits()
	for i, v := range covering {
		out.CoveringVRPs[i] = ROVCheckVRP{
			VRPResponse: vrpResponse(v),
			ASNMatch:    v.ASN == origin,
			LengthOK:    bits <= int(v.MaxLength),
		}
	}
	writeJSON(w, out)
}
