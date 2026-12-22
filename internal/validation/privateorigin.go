package validation

import (
	"fmt"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/peergroup"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/rov"
)

// Private-origin substitution: what AS the Internet sees as a route's origin
// once the operator's border routers remove private ASes, so that ROV
// checks that AS rather than the private one.
//
// It applies only to a peer whose peer groups set private-origin-as, and
// only to a route whose origin AS (RFC 6811, types.Route.OriginAS) comes
// from its AS_PATH and is private (RFC 6996, types.IsPrivateASN). An origin
// the router supplies (empty path, a path ending in a confederation
// segment), NONE (a final AS_SET) or a public origin is validated as it is.
//
// The path walked is the one ASPA verifies (VerificationPath): without the
// copies of the router's own AS that FRR 10.2 puts first, which are not
// part of the path the route was received with. From the origin end:
//
//   - private-origin-mode nearest-public (the default; routers that remove
//     every private AS): skip private ASes, prepends included; the first
//     AS that is not private is the origin. If none is left, the whole
//     path is private: private-origin-as.
//   - all-private (routers that remove private ASes only when the whole
//     path is private): a whole private path is private-origin-as; any
//     other path is validated as it is.
//
// The walk stops without a substitution at a segment that is not an
// AS_SEQUENCE (an AS_SET or confederation segment) before it finds a
// non-private AS: what the router would announce is not one AS then.
// Reserved ASNs (0, 23456, 65535, 4294967295) are not private: the walk
// stops at them, as a router's private-AS removal does.

// privateOrigin works out route's private-origin substitution under mode:
// the AS to validate as, and whether it is because the whole path is
// private. ok is false when route keeps its origin.
func privateOrigin(route *types.Route, mode string) (as uint32, wholePath, ok bool) {
	origin, src := route.OriginAS()
	if src != types.OriginFromPath || !types.IsPrivateASN(origin) {
		return 0, false, false
	}
	v, _ := VerificationPath(route)
	segs := v.ASPathRaw
	if len(segs) == 0 {
		segs = []types.ASSegment{{Type: types.ASSegmentSequence, ASNs: v.ASPath}}
	}
	// A router removes leading confederation segments at the confederation
	// border (RFC 5065 §4.1), so they do not hide a private origin.
	for len(segs) > 0 && segs[0].Type.IsConfed() {
		segs = segs[1:]
	}
	for i := len(segs) - 1; i >= 0; i-- {
		seg := segs[i]
		if seg.Type != types.ASSegmentSequence {
			return 0, false, false
		}
		for j := len(seg.ASNs) - 1; j >= 0; j-- {
			if a := seg.ASNs[j]; !types.IsPrivateASN(a) {
				if mode == config.PrivateOriginAllPrivate {
					return 0, false, false // mixed path: announced as it is
				}
				return a, false, true
			}
		}
	}
	return 0, true, true
}

// substitution is the ROV substitution for route under its peer-group
// profile p: none unless p sets private-origin-as and route's origin is a
// private AS the mode replaces. The note says which AS and why.
func substitution(route *types.Route, p peergroup.Profile) rov.Substitution {
	if p.PrivateOriginAS.AS == 0 {
		return rov.Substitution{}
	}
	if route.RIBType == types.AdjRIBOutPost && route.LocalASN != 0 && route.PeerASN != route.LocalASN {
		// An eBGP Adj-RIB-Out post-policy path is the announced one: a
		// private AS still in it is what the neighbor sees.
		return rov.Substitution{}
	}
	mode, modeFrom := p.PrivateOriginMode.Mode, "the default"
	if mode == "" {
		mode = config.PrivateOriginNearestPublic
	} else {
		modeFrom = "group " + p.PrivateOriginMode.Group
	}
	as, whole, ok := privateOrigin(route, mode)
	if !ok {
		return rov.Substitution{}
	}
	origin := route.OriginASN()
	if whole {
		return rov.Substitution{AS: p.PrivateOriginAS.AS, Note: fmt.Sprintf(
			"validated as AS%d (private-origin-as, group %s): whole path private, origin AS%d (private-origin-mode %s, %s)",
			p.PrivateOriginAS.AS, p.PrivateOriginAS.Group, origin, mode, modeFrom)}
	}
	return rov.Substitution{AS: as, Note: fmt.Sprintf(
		"validated as AS%d: nearest public AS before private origin AS%d (private-origin-mode %s, %s; private-origin-as from group %s)",
		as, origin, mode, modeFrom, p.PrivateOriginAS.Group)}
}
