// Package vrf names BMP peer instances by VRF.
//
// A peer instance is identified by its monitored router and its BMP Peer
// Distinguisher (RFC 7854 §4.2; for a Loc-RIB instance, RFC 9069 §4.1).
// Distinguisher 0 is the global routing table, named global, whatever the
// peer type. Any other distinguisher is named by the first vrfs entry that
// matches it, or by nothing: such routes keep their raw RD, are never
// dropped or merged, and are grouped as unnamed only for filters and the
// vrf metric label.
package vrf

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// The reserved names, as scope defines them.
const (
	Global  = scope.VRFGlobal
	Unnamed = scope.VRFUnnamed
)

// Def is one parsed vrfs entry.
type Def struct {
	Name    string
	RDs     []scope.RDPattern
	Routers []scope.RouterPattern // empty = every router
}

// Compile parses the vrfs config. config.Load has validated it already;
// the errors are for configs that did not come through Load.
func Compile(cfgs []config.VRFConfig) ([]Def, error) {
	defs := make([]Def, 0, len(cfgs))
	for i, c := range cfgs {
		if c.Name == Global || c.Name == Unnamed {
			return nil, fmt.Errorf("vrfs[%d]: the VRF name %q is reserved", i, c.Name)
		}
		if err := scope.ValidVRFName(c.Name); err != nil {
			return nil, fmt.Errorf("vrfs[%d]: %w", i, err)
		}
		s, err := scope.Parse(scope.Config{RDs: c.RDs, Routers: c.Routers})
		if err != nil {
			return nil, fmt.Errorf("vrfs[%d] (%s): %w", i, c.Name, err)
		}
		defs = append(defs, Def{Name: c.Name, RDs: s.RDs, Routers: s.Routers})
	}
	return defs, nil
}

type instance struct {
	router netip.Addr
	rd     uint64
}

// Resolver names peer instances. It caches each instance's name; a router's
// entries are dropped when its BMP Initiation arrives (Invalidate), so that
// sysName router patterns apply from then on. The vrfs config is not
// reloaded at run time, so nothing else can make an entry stale.
//
// A nil *Resolver is valid: it knows no VRFs, so it names distinguisher 0
// global and every other one unnamed.
type Resolver struct {
	defs  []Def
	names []string
	// routerName returns a router's BMP sysName, "" if not known; called
	// only when some entry has a sysName router pattern.
	routerName    func(netip.Addr) string
	needsSysNames bool

	mu    sync.RWMutex
	cache map[instance]string
	// gen counts Invalidate calls, so that a name resolved with a sysName
	// from before an Invalidate is not cached after it.
	gen uint64
}

// NewResolver returns a Resolver for defs. routerName may be nil when no
// entry has a sysName pattern.
func NewResolver(defs []Def, routerName func(netip.Addr) string) *Resolver {
	r := &Resolver{defs: defs, routerName: routerName, cache: map[instance]string{}}
	for _, d := range defs {
		r.names = append(r.names, d.Name)
		if (&scope.Scope{Routers: d.Routers}).NeedsRouterName() {
			r.needsSysNames = true
		}
	}
	return r
}

// Name returns the VRF name of the instance with distinguisher rd on
// router: global for 0, a configured name, or "" when none names it.
func (r *Resolver) Name(router netip.Addr, rd uint64) string {
	if rd == 0 {
		return Global
	}
	if r == nil || len(r.defs) == 0 {
		return ""
	}
	k := instance{router.Unmap(), rd}
	r.mu.RLock()
	name, ok := r.cache[k]
	gen := r.gen
	r.mu.RUnlock()
	if ok {
		return name
	}
	name = r.resolve(k)
	r.mu.Lock()
	if r.gen == gen {
		r.cache[k] = name
	}
	r.mu.Unlock()
	return name
}

func (r *Resolver) resolve(k instance) string {
	var sysName string
	if r.needsSysNames && r.routerName != nil {
		sysName = r.routerName(k.router)
	}
	for _, d := range r.defs {
		if !slices.ContainsFunc(d.RDs, func(p scope.RDPattern) bool { return p.Match(k.rd) }) {
			continue
		}
		if len(d.Routers) > 0 && !slices.ContainsFunc(d.Routers, func(p scope.RouterPattern) bool {
			return p.Match(k.router, sysName)
		}) {
			continue
		}
		return d.Name
	}
	return ""
}

// Of returns a route's VRF name (see Name).
func (r *Resolver) Of(rt *types.Route) string { return r.Name(rt.Router, rt.PeerDistinguisher) }

// OfPeer returns a peer's VRF name (see Name).
func (r *Resolver) OfPeer(p types.PeerRef) string { return r.Name(p.Router, p.Distinguisher) }

// Label returns the vrf metric label of a VRF name as Name returns it:
// the name itself, or unnamed for "".
func Label(name string) string {
	if name == "" {
		return Unnamed
	}
	return name
}

// Invalidate drops the cached names of router's instances: its sysName may
// have changed. The BMP listener calls it when an Initiation arrives.
func (r *Resolver) Invalidate(router netip.Addr) {
	if r == nil || !r.needsSysNames {
		return
	}
	router = router.Unmap()
	r.mu.Lock()
	r.gen++
	for k := range r.cache {
		if k.router == router {
			delete(r.cache, k)
		}
	}
	r.mu.Unlock()
}

// Names returns the configured VRF names, in config order.
func (r *Resolver) Names() []string {
	if r == nil {
		return nil
	}
	return slices.Clone(r.names)
}

// Labels returns every vrf metric label value: the configured names, then
// global and unnamed. The set is fixed by configuration.
func (r *Resolver) Labels() []string {
	return append(r.Names(), Global, Unnamed)
}

// Known reports whether name is a configured VRF, global or unnamed.
func (r *Resolver) Known(name string) bool {
	return name == Global || name == Unnamed || (r != nil && slices.Contains(r.names, name))
}
