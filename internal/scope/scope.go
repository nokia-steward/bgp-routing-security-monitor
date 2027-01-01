// Package scope says which part of the network something applies to:
// routers, VRFs, route distinguishers, peers, peer ASNs and peer groups.
//
// It is the one scope type of RAVEN's routing intent. Route filters
// (/api/v1/routes, watch, explain, peers, audit, rtr impact) and the VRF
// definitions' routers use it now; peer-group matching and event rule
// conditions use the same type, unchanged. A new user of a scope builds a
// Subject for what it matches and calls Matches; it never adds a dimension
// of its own.
package scope

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The two VRF names RAVEN reserves.
const (
	// VRFGlobal is the global routing table: the peers and Loc-RIB
	// instances with distinguisher 0, whatever their BMP peer type.
	VRFGlobal = "global"
	// VRFUnnamed stands for every instance whose distinguisher no
	// configured VRF names. Such routes keep their raw RD everywhere; this
	// name only groups them, for filters and the vrf metric label.
	VRFUnnamed = "unnamed"
)

var vrfNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ValidVRFName checks a VRF name's syntax: letters, digits, '.', '_' and
// '-'. No ':' is allowed, so a name never reads as a raw RD in output.
func ValidVRFName(name string) error {
	if !vrfNameRE.MatchString(name) {
		return fmt.Errorf("invalid VRF name %q: use letters, digits, '.', '_' and '-'", name)
	}
	return nil
}

// Config is a scope as YAML and the API spell it. Every dimension given
// must match; within a dimension, any value matches.
type Config struct {
	// Routers are monitored routers: an address or CIDR, or a BMP sysName
	// glob (* and ?). A sysName matches once the router's BMP Initiation
	// has been seen.
	Routers []string `mapstructure:"routers"`
	// VRFs are VRF names: configured ones, global, or unnamed.
	VRFs []string `mapstructure:"vrfs"`
	// RDs are raw route distinguishers or RD patterns (ParseRDPattern).
	RDs []string `mapstructure:"rds"`
	// Peers are BGP peer addresses or CIDRs, IPv4 or IPv6.
	Peers []string `mapstructure:"peers"`
	// ASNs are peer AS numbers or ranges ("64512-65534").
	ASNs []string `mapstructure:"asns"`
	// PeerGroups are peer-group names.
	PeerGroups []string `mapstructure:"peer-groups"`
}

// Scope is a parsed Config. The zero Scope matches everything.
type Scope struct {
	Routers    []RouterPattern
	VRFs       []string
	RDs        []RDPattern
	Peers      []netip.Prefix // masked, IPv4 unmapped
	PeerASNs   []ASNRange
	PeerGroups []string
}

// Subject is what a Scope is matched against: one peer instance as one
// monitored router reports it.
type Subject struct {
	Router netip.Addr // unmapped
	// RouterName is the router's BMP Initiation sysName, "" if not known.
	RouterName string
	// VRF is the instance's VRF name: a configured name, VRFGlobal, or ""
	// when no configured VRF names its RD.
	VRF      string
	RD       uint64
	PeerType uint8
	Peer     netip.Addr // unmapped; the zero address for a Loc-RIB instance
	PeerASN  uint32
	// PeerGroups are the peer-groups entries the peer matched, in config
	// order; none if it matched none. A peer can be in several groups.
	PeerGroups []string
}

// Parse reads a Config. Errors name the dimension and the value.
func Parse(c Config) (Scope, error) {
	var s Scope
	for _, v := range c.Routers {
		p, err := ParseRouterPattern(v)
		if err != nil {
			return Scope{}, fmt.Errorf("routers: %w", err)
		}
		s.Routers = append(s.Routers, p)
	}
	for _, v := range c.VRFs {
		if err := ValidVRFName(v); err != nil {
			return Scope{}, fmt.Errorf("vrfs: %w", err)
		}
		s.VRFs = append(s.VRFs, v)
	}
	for _, v := range c.RDs {
		p, err := ParseRDPattern(v)
		if err != nil {
			return Scope{}, fmt.Errorf("rds: %w", err)
		}
		s.RDs = append(s.RDs, p)
	}
	for _, v := range c.Peers {
		p, err := ParsePeer(v)
		if err != nil {
			return Scope{}, fmt.Errorf("peers: %w", err)
		}
		s.Peers = append(s.Peers, p)
	}
	for _, v := range c.ASNs {
		r, err := ParseASNRange(v)
		if err != nil {
			return Scope{}, fmt.Errorf("asns: %w", err)
		}
		s.PeerASNs = append(s.PeerASNs, r)
	}
	for _, v := range c.PeerGroups {
		if strings.TrimSpace(v) == "" {
			return Scope{}, fmt.Errorf("peer-groups: empty name")
		}
		s.PeerGroups = append(s.PeerGroups, v)
	}
	return s, nil
}

// IsZero reports whether the scope matches everything.
func (s *Scope) IsZero() bool {
	return len(s.Routers) == 0 && len(s.VRFs) == 0 && len(s.RDs) == 0 &&
		len(s.Peers) == 0 && len(s.PeerASNs) == 0 && len(s.PeerGroups) == 0
}

// NeedsRouterName reports whether matching needs Subject.RouterName: some
// router pattern is a sysName glob.
func (s *Scope) NeedsRouterName() bool {
	return slices.ContainsFunc(s.Routers, func(p RouterPattern) bool { return !p.prefix.IsValid() })
}

// NeedsVRF reports whether matching needs Subject.VRF.
func (s *Scope) NeedsVRF() bool { return len(s.VRFs) > 0 }

// CheckVRFs reports the first VRF name in the scope that known does not
// accept. global and unnamed are always accepted.
func (s *Scope) CheckVRFs(known func(string) bool) error {
	for _, v := range s.VRFs {
		if v != VRFGlobal && v != VRFUnnamed && !known(v) {
			return fmt.Errorf("unknown VRF %q", v)
		}
	}
	return nil
}

// SinglePeer returns the one peer address the scope allows, if its peer
// dimension is exactly one host address: what a peer-address index can
// look up.
func (s *Scope) SinglePeer() (netip.Addr, bool) {
	if len(s.Peers) != 1 || !s.Peers[0].IsSingleIP() {
		return netip.Addr{}, false
	}
	return s.Peers[0].Addr(), true
}

// Matches reports whether x is in the scope.
func (s *Scope) Matches(x Subject) bool {
	return s.matchRouter(x) && s.matchVRF(x.VRF) && s.matchRD(x.RD) &&
		s.matchPeer(x.Peer) && s.matchASN(x.PeerASN) && s.matchGroups(x.PeerGroups)
}

func (s *Scope) matchRouter(x Subject) bool {
	if len(s.Routers) == 0 {
		return true
	}
	for _, p := range s.Routers {
		if p.Match(x.Router, x.RouterName) {
			return true
		}
	}
	return false
}

func (s *Scope) matchVRF(vrf string) bool {
	if len(s.VRFs) == 0 {
		return true
	}
	for _, v := range s.VRFs {
		if v == vrf || (v == VRFUnnamed && vrf == "") {
			return true
		}
	}
	return false
}

func (s *Scope) matchRD(rd uint64) bool {
	if len(s.RDs) == 0 {
		return true
	}
	for _, p := range s.RDs {
		if p.Match(rd) {
			return true
		}
	}
	return false
}

func (s *Scope) matchPeer(a netip.Addr) bool {
	if len(s.Peers) == 0 {
		return true
	}
	a = a.Unmap()
	for _, p := range s.Peers {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (s *Scope) matchASN(asn uint32) bool {
	if len(s.PeerASNs) == 0 {
		return true
	}
	for _, r := range s.PeerASNs {
		if r.Lo <= asn && asn <= r.Hi {
			return true
		}
	}
	return false
}

// matchGroups reports whether any of the subject's groups is listed. A
// subject in no group never matches a peer-group scope.
func (s *Scope) matchGroups(gs []string) bool {
	if len(s.PeerGroups) == 0 {
		return true
	}
	for _, g := range gs {
		if g != "" && slices.Contains(s.PeerGroups, g) {
			return true
		}
	}
	return false
}

// RouterPattern matches a monitored router by address or CIDR, or by a
// glob on its BMP sysName.
type RouterPattern struct {
	text   string
	prefix netip.Prefix // valid for an address or CIDR
}

// ParseRouterPattern reads an address, a CIDR (host bits ignored, IPv4-mapped
// taken as IPv4) or, otherwise, a sysName glob.
func ParseRouterPattern(s string) (RouterPattern, error) {
	if strings.TrimSpace(s) != s || s == "" {
		return RouterPattern{}, fmt.Errorf("invalid router %q: want an address, a CIDR or a sysName", s)
	}
	if p, err := ParsePeer(s); err == nil {
		return RouterPattern{text: s, prefix: p}, nil
	}
	if strings.ContainsAny(s, "/ \t") {
		return RouterPattern{}, fmt.Errorf("invalid router %q: want an address, a CIDR or a sysName", s)
	}
	return RouterPattern{text: s}, nil
}

// Match reports whether the router at addr, with sysName name ("" if not
// known), matches. A sysName glob never matches an unknown name.
func (p RouterPattern) Match(addr netip.Addr, name string) bool {
	if p.prefix.IsValid() {
		return p.prefix.Contains(addr.Unmap())
	}
	return name != "" && glob(p.text, name)
}

// String returns the pattern as given.
func (p RouterPattern) String() string { return p.text }

// ParsePeer reads an address or CIDR, IPv4 or IPv6, with IPv4-mapped
// addresses taken as IPv4 and host bits masked off.
func ParsePeer(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid address %q: zones are not supported", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid address or CIDR %q", s)
	}
	if p.Addr().Is4In6() {
		bits := p.Bits() - 96
		if bits < 0 {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: an IPv4-mapped prefix must be /96 or longer", s)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), bits)
	}
	return p.Masked(), nil
}

// ASNRange is an inclusive range of AS numbers.
type ASNRange struct{ Lo, Hi uint32 }

// ParseASNRange reads an AS number ("65000") or range ("64512-65534").
func ParseASNRange(s string) (ASNRange, error) {
	lo, hi, isRange := strings.Cut(s, "-")
	if !isRange {
		hi = lo
	}
	l, err1 := strconv.ParseUint(strings.TrimSpace(lo), 10, 32)
	h, err2 := strconv.ParseUint(strings.TrimSpace(hi), 10, 32)
	if err1 != nil || err2 != nil {
		return ASNRange{}, fmt.Errorf("invalid ASN %q: want an AS number or a range lo-hi", s)
	}
	if l > h {
		return ASNRange{}, fmt.Errorf("invalid ASN range %q: the first number is above the second", s)
	}
	return ASNRange{uint32(l), uint32(h)}, nil
}

// DisplayVRF is how a peer instance's VRF reads in a table: its VRF name,
// or, when no configured VRF names it, its raw RD (a VRF name has no ':',
// so the two never look alike). With neither, as from a daemon that predates
// the vrf field and reports no RD, it is the global table.
func DisplayVRF(vrf, rd string) string {
	switch {
	case vrf != "":
		return vrf
	case rd != "":
		return rd
	}
	return VRFGlobal
}
