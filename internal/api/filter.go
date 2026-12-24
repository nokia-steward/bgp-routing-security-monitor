package api

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/vrf"
)

// routeFilter is the route query of /api/v1/routes and /api/v1/watch: every
// filter given must match. Each used to be honoured only when no filter
// before it in a fixed order was given, so --prefix with --peer returned the
// prefix from every peer.
type routeFilter struct {
	prefix netip.Prefix // invalid = any
	// pmatch says how prefix matches: exactly, or also its less specifics
	// (covering) or more specifics (longer).
	pmatch  prefixMatch
	origin  uint32 // origin ASN; 0 = any
	posture types.SecurityPosture
	// afi is the address family a route's prefix must be of: 4, 6, or 0
	// for either.
	afi uint8
	// scope is where a route must come from: router, VRF, RD and peer
	// (parseScope). scoped is !scope.IsZero(); needName and needVRF say
	// whether matching it needs the router's sysName and the VRF name,
	// which env looks up.
	scope             scope.Scope
	scoped            bool
	needName, needVRF bool
	env               filterEnv
	// ribs are the RIBs to list: the rib parameter's, or the default view
	// (types.DefaultView: adj-rib-in-pre and loc-rib) when it is absent,
	// for routes and watch alike.
	ribs types.RIBSet
}

// prefixMatch is the match query parameter: how a route's prefix must
// relate to the prefix parameter.
type prefixMatch uint8

const (
	// matchExact: the route's prefix is the prefix. The default.
	matchExact prefixMatch = iota
	// matchCovering: the prefix or any less specific prefix covering it.
	matchCovering
	// matchLonger: the prefix or any more specific prefix within it.
	matchLonger
)

// parsePrefixMatch reads a match value: exact (or empty), covering or
// longer.
func parsePrefixMatch(v string) (prefixMatch, error) {
	switch v {
	case "", "exact":
		return matchExact, nil
	case "covering":
		return matchCovering, nil
	case "longer":
		return matchLonger, nil
	}
	return 0, fmt.Errorf("invalid match %q: want exact, covering or longer", v)
}

// matches reports whether p relates to want as m says. Prefixes of
// different address families never match.
func (m prefixMatch) matches(want, p netip.Prefix) bool {
	switch m {
	case matchCovering:
		return p.Bits() <= want.Bits() && p.Contains(want.Addr())
	case matchLonger:
		return want.Bits() <= p.Bits() && want.Contains(p.Addr())
	}
	return p == want
}

// filterEnv is what matching a scope needs besides the route: router
// sysNames and VRF names.
type filterEnv struct {
	routerName func(netip.Addr) string // nil: no router has a known sysName
	vrfs       *vrf.Resolver           // nil: no VRFs configured
}

// subject is the scope.Subject of a route's peer instance. RouterName and
// VRF are looked up only when name and vrfName say the scope needs them.
func (e filterEnv) subject(r *types.Route, name, vrfName bool) scope.Subject {
	x := scope.Subject{Router: r.Router.Unmap(), RD: r.PeerDistinguisher, PeerType: r.PeerType,
		Peer: r.PeerAddr.Unmap(), PeerASN: r.PeerASN}
	if name && e.routerName != nil {
		x.RouterName = e.routerName(x.Router)
	}
	if vrfName {
		x.VRF = e.vrfs.Of(r)
	}
	return x
}

// peerSubject is the scope.Subject of a peer.
func (e filterEnv) peerSubject(p types.PeerRef, peerType uint8, asn uint32) scope.Subject {
	x := scope.Subject{Router: p.Router.Unmap(), RD: p.Distinguisher, PeerType: peerType, Peer: p.Addr.Unmap(),
		PeerASN: asn, VRF: e.vrfs.OfPeer(p)}
	if e.routerName != nil {
		x.RouterName = e.routerName(x.Router)
	}
	return x
}

// parseScope reads the scope query parameters that routes, watch, explain,
// peers, status and audit share:
//
//   - router: a router address or CIDR, or a BMP sysName or sysName glob
//     (* and ?), which matches a router once its Initiation has been seen;
//   - peer: a BGP peer address or CIDR;
//   - vrf: VRF names, comma-separated or repeated: configured ones, global
//     (distinguisher 0) or unnamed (every RD no configured VRF names);
//   - rd: raw route distinguishers or RD patterns, comma-separated or
//     repeated.
//
// An unknown VRF name is an error naming the known ones, so that a typo
// does not read as "no routes".
func parseScope(q url.Values, vrfs *vrf.Resolver) (scope.Scope, error) {
	var c scope.Config
	if v := q.Get("router"); v != "" {
		c.Routers = []string{v}
	}
	if v := q.Get("peer"); v != "" {
		if _, err := scope.ParsePeer(v); err != nil {
			return scope.Scope{}, fmt.Errorf("invalid peer address: %w", err)
		}
		c.Peers = []string{v}
	}
	c.VRFs = listParam(q, "vrf")
	c.RDs = listParam(q, "rd")
	sc, err := scope.Parse(c)
	if err != nil {
		return scope.Scope{}, err
	}
	return sc, checkVRFs(sc, vrfs)
}

// checkVRFs refuses a VRF name in sc that vrfs does not know, naming the
// ones it does.
func checkVRFs(sc scope.Scope, vrfs *vrf.Resolver) error {
	if err := sc.CheckVRFs(vrfs.Known); err != nil {
		return fmt.Errorf("%w: want one of %s", err, strings.Join(vrfs.Labels(), ", "))
	}
	return nil
}

// listParam reads a parameter's values, comma-separated or repeated, with
// blanks dropped.
func listParam(q url.Values, name string) []string {
	var out []string
	for _, v := range q[name] {
		for _, n := range strings.Split(v, ",") {
			if n = strings.TrimSpace(n); n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

// parseRIBs reads the rib query parameter: RIB names (types.ParseRIBType,
// so pre-policy and post-policy are accepted too), comma-separated or
// repeated. Absent, it is the default view.
func parseRIBs(q url.Values) (types.RIBSet, error) {
	var names []string
	for _, v := range q["rib"] {
		for _, n := range strings.Split(v, ",") {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
	}
	if len(names) == 0 {
		return types.DefaultView, nil
	}
	return types.ParseRIBSet(names)
}

// ParseAFI reads an address family, as the afi query parameter and the CLI's
// --afi take it: ipv4 or ipv6 (v4 and v6, 4 and 6 also do), or empty for
// either. It returns 4, 6 or 0.
func ParseAFI(v string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return 0, nil
	case "ipv4", "v4", "4":
		return 4, nil
	case "ipv6", "v6", "6":
		return 6, nil
	}
	return 0, fmt.Errorf("invalid afi %q: want ipv4 or ipv6", v)
}

// parseRouteFilter reads the prefix, match, origin-asn, posture, afi and rib
// query parameters, and the scope ones (parseScope): router, peer, vrf and
// rd. env names routers and VRFs.
func parseRouteFilter(q url.Values, env filterEnv) (routeFilter, error) {
	f := routeFilter{env: env}
	sc, err := parseScope(q, env.vrfs)
	if err != nil {
		return f, err
	}
	f.setScope(sc)
	if v := q.Get("prefix"); v != "" {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return f, fmt.Errorf("invalid prefix: %w", err)
		}
		f.prefix = p
	}
	m, err := parsePrefixMatch(q.Get("match"))
	if err != nil {
		return f, err
	}
	if m != matchExact {
		if !f.prefix.IsValid() {
			return f, fmt.Errorf("match %s needs a prefix", q.Get("match"))
		}
		// Containment is about the network, not host bits a user typed.
		f.prefix = f.prefix.Masked()
	}
	f.pmatch = m
	if v := q.Get("origin-asn"); v != "" {
		asn, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return f, fmt.Errorf("invalid ASN: %w", err)
		}
		f.origin = uint32(asn)
	}
	f.posture = types.SecurityPosture(q.Get("posture"))
	afi, err := ParseAFI(q.Get("afi"))
	if err != nil {
		return f, err
	}
	f.afi = afi
	ribs, err := parseRIBs(q)
	if err != nil {
		return f, fmt.Errorf("invalid rib: %w", err)
	}
	f.ribs = ribs
	return f, nil
}

// setScope sets the filter's scope and what matching it needs.
func (f *routeFilter) setScope(sc scope.Scope) {
	f.scope, f.scoped = sc, !sc.IsZero()
	f.needName, f.needVRF = sc.NeedsRouterName(), sc.NeedsVRF()
}

// match reports whether r passes every filter. A peer or router matches in
// either its plain IPv4 or its IPv4-mapped IPv6 form.
func (f *routeFilter) match(r *types.Route) bool {
	ribs := f.ribs
	if ribs == 0 {
		ribs = types.DefaultView // a filter not from parseRouteFilter
	}
	return (!f.prefix.IsValid() || f.pmatch.matches(f.prefix, r.Prefix)) &&
		(f.origin == 0 || r.OriginASN() == f.origin) &&
		(f.posture == "" || types.PostureOf(r) == f.posture) &&
		(f.afi == 0 || routeAFI(r.Prefix) == f.afi) &&
		ribs.Has(r.RIBType) &&
		(!f.scoped || f.scope.Matches(f.env.subject(r, f.needName, f.needVRF)))
}

// routeAFI is the address family of a route's prefix: 4 or 6. An
// IPv4-mapped IPv6 prefix is IPv6, as the NLRI that carried it was.
func routeAFI(p netip.Prefix) uint8 {
	if p.Addr().Is4() {
		return 4
	}
	return 6
}

// routes returns the table's routes of the filter's RIBs (the default view
// unless the rib parameter names others) that pass the filter, starting from
// the most selective index the filter allows. The prefix and origin indexes
// hold every RIB and are looked up for the filter's; the posture index holds
// the default view only, so for RIBs outside it a posture filter scans them.
func (f *routeFilter) routes(t *routetable.Table) []*types.Route {
	var candidates []*types.Route
	switch {
	case f.prefix.IsValid() && f.pmatch == matchCovering:
		candidates = t.GetCoveringIn(f.prefix, f.ribs)
	case f.prefix.IsValid() && f.pmatch == matchLonger:
		candidates = t.GetWithinIn(f.prefix, f.ribs)
	case f.prefix.IsValid():
		candidates = t.GetByPrefixIn(f.prefix, f.ribs)
	case f.origin != 0:
		candidates = t.GetByOriginASNIn(f.origin, f.ribs)
	case f.singlePeer().IsValid():
		candidates = t.GetByPeerIn(f.singlePeer(), f.ribs)
	case f.posture != "" && routetable.PostureIndexed(f.ribs):
		candidates = t.GetByPostureIn(f.posture, f.ribs)
	case f.posture != "" || f.scoped || f.afi != 0:
		candidates = t.AllIn(f.ribs)
	default:
		return t.AllIn(f.ribs)
	}
	// Every candidate source above is of the filter's RIBs alone.
	out := candidates[:0]
	for _, r := range candidates {
		if f.match(r) {
			out = append(out, r)
		}
	}
	return out
}

// singlePeer is the one peer address the filter allows, if it names one
// host: what the peer index can look up. Invalid otherwise.
func (f *routeFilter) singlePeer() netip.Addr {
	a, _ := f.scope.SinglePeer()
	return a
}
