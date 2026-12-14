package audit

import (
	"sort"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/peergroup"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

const maxOffenders = 10
const maxOffenderPrefixes = 5

// rovCovered reports whether ROV checked r and found it covered: Valid or
// Invalid. NotFound is checked and not covered; NotEvaluated (ROV switched
// off, or a route not validated yet) was not checked, so it is not
// coverage either, as the posture summary counts it apart (not-evaluated,
// pending).
func rovCovered(r *types.Route) bool {
	return r.ROV.State == types.ROVValid || r.ROV.State == types.ROVInvalid
}

// aspaCovered reports whether ASPA verification found records for r's path:
// any state but Unknown (no records) and NotEvaluated (ASPA switched off,
// or a route not validated yet).
func aspaCovered(r *types.Route) bool {
	return r.ASPA.State != types.ASPAUnknown && r.ASPA.State != types.ASPANotEvaluated
}

// worse reports whether posture a is worse than b (types.PostureRank).
func worse(a, b string) bool {
	return types.PostureRank(types.SecurityPosture(a)) > types.PostureRank(types.SecurityPosture(b))
}

// Analyze computes a RouterAuditReport for the given address from the routes
// of one RIB in the supplied route slice; a report that added up RIBs
// counted a route once per RIB in its totals, coverage and offenders.
//
// A route matches the address by its peer address. A Loc-RIB route has the
// zero peer address (RFC 9069), so it matches by its monitored router's
// address instead. Both are compared with IPv4-mapped forms unmapped, as
// the API filter does. An empty address matches all routes. vrfOf names a
// peer instance's VRF for its row (vrf.Resolver.OfPeer); nil names
// distinguisher 0 global and every other one "". profileOf gives a route's
// peer-group profile, so the recommendations can name the groups that
// switched ROV or ASPA off; nil names none. It is a pure function: no I/O,
// no side-effects, safe to call from tests.
func Analyze(addr string, rib types.RIBType, routes []*types.Route, vrfOf func(types.PeerRef) string,
	profileOf func(*types.Route) peergroup.Profile) *RouterAuditReport {
	if vrfOf == nil {
		vrfOf = func(p types.PeerRef) string {
			if p.Distinguisher == 0 {
				return "global"
			}
			return ""
		}
	}
	var local []*types.Route
	for _, r := range routes {
		if r.RIBType != rib {
			continue
		}
		match := r.PeerAddr.Unmap().String()
		if rib == types.LocRIB {
			match = r.Router.Unmap().String()
		}
		if addr == "" || match == addr {
			local = append(local, r)
		}
	}

	report := &RouterAuditReport{
		RouterID:       addr,
		RIB:            rib.String(),
		GeneratedAt:    time.Now(),
		TotalRoutes:    len(local),
		PostureSummary: make(map[string]int),
	}

	if len(local) == 0 {
		report.Recommendations = generateRecommendations(report)
		return report
	}

	type peerAccum struct {
		peerASN  uint32
		total    int
		rovCov   int
		aspaCov  int
		postures map[string]int
	}
	// One row per peer on one router, in one instance: the same address on
	// two routers or in two VRFs is two peers.
	peers := make(map[types.PeerRef]*peerAccum)

	type offenderAccum struct {
		count    int
		posture  string
		prefixes []string
	}
	offenders := make(map[uint32]*offenderAccum)

	var rovCov, aspaCov int

	for _, r := range local {
		posture := string(types.PostureOf(r)) // pending if never validated

		report.PostureSummary[posture]++
		var prof *peergroup.Profile
		if profileOf != nil {
			p := profileOf(r)
			prof = &p
		}
		report.checks.add(r, prof)

		if rovCovered(r) {
			rovCov++
		}
		if aspaCovered(r) {
			aspaCov++
		}

		peerKey := r.Peer()
		if peers[peerKey] == nil {
			peers[peerKey] = &peerAccum{
				peerASN:  r.PeerASN,
				postures: make(map[string]int),
			}
		}
		pa := peers[peerKey]
		pa.total++
		pa.postures[posture]++
		if rovCovered(r) {
			pa.rovCov++
		}
		if aspaCovered(r) {
			pa.aspaCov++
		}

		if posture == "origin-invalid" || posture == "path-suspect" {
			asn := r.OriginASN()
			if asn == 0 {
				asn = r.PeerASN
			}
			if asn != 0 {
				off := offenders[asn]
				if off == nil {
					off = &offenderAccum{}
					offenders[asn] = off
				}
				off.count++
				if off.posture == "" || worse(posture, off.posture) {
					off.posture = posture
				}
				if len(off.prefixes) < maxOffenderPrefixes {
					off.prefixes = append(off.prefixes, r.Prefix.String())
				}
			}
		}
	}

	total := len(local)
	report.ROVCoverage = float64(rovCov) / float64(total)
	report.ASPACoverage = float64(aspaCov) / float64(total)

	for peerKey, pa := range peers {
		pr := PeerAuditReport{
			Router:            peerKey.Router.String(),
			PeerAddr:          peerKey.Addr.String(),
			PeerDistinguisher: types.FormatRD(peerKey.Distinguisher),
			VRF:               vrfOf(peerKey),
			PeerASN:           pa.peerASN,
			TotalRoutes:       pa.total,
			PostureSummary:    pa.postures,
		}
		if pa.total > 0 {
			pr.ROVCoverage = float64(pa.rovCov) / float64(pa.total)
			pr.ASPACoverage = float64(pa.aspaCov) / float64(pa.total)
		}
		report.Peers = append(report.Peers, pr)
	}
	sort.Slice(report.Peers, func(i, j int) bool {
		a, b := report.Peers[i], report.Peers[j]
		if a.TotalRoutes != b.TotalRoutes {
			return a.TotalRoutes > b.TotalRoutes
		}
		if a.Router != b.Router {
			return a.Router < b.Router
		}
		if a.PeerAddr != b.PeerAddr {
			return a.PeerAddr < b.PeerAddr
		}
		return a.PeerDistinguisher < b.PeerDistinguisher
	})

	type kv struct {
		asn  uint32
		data *offenderAccum
	}
	var offList []kv
	for asn, data := range offenders {
		offList = append(offList, kv{asn, data})
	}
	sort.Slice(offList, func(i, j int) bool {
		if offList[i].data.count != offList[j].data.count {
			return offList[i].data.count > offList[j].data.count
		}
		return offList[i].asn < offList[j].asn
	})
	if len(offList) > maxOffenders {
		offList = offList[:maxOffenders]
	}
	for _, item := range offList {
		report.TopOffenders = append(report.TopOffenders, OffenderEntry{
			OriginASN: item.asn,
			Count:     item.data.count,
			Posture:   item.data.posture,
			Prefixes:  item.data.prefixes,
		})
	}

	report.Recommendations = generateRecommendations(report)
	return report
}
