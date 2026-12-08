package vrf

import (
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

var (
	upe1 = netip.MustParseAddr("192.0.2.1")
	upe2 = netip.MustParseAddr("192.0.2.2")
)

func rd(t *testing.T, s string) uint64 {
	t.Helper()
	for _, r := range []uint64{0x0000_fde8_00000064, 0x0000_fde8_000000c8, 0x0000_fde8_0000012c, 0x0000_fde8_00000065} {
		if types.FormatRD(r) == s {
			return r
		}
	}
	t.Fatalf("no RD %s", s)
	return 0
}

// sysNames is a router directory whose names a test can change.
type sysNames struct {
	mu sync.Mutex
	m  map[netip.Addr]string
}

func (s *sysNames) name(a netip.Addr) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[a]
}

func (s *sysNames) set(a netip.Addr, n string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[a] = n
}

func resolver(t *testing.T, names *sysNames, cfg ...config.VRFConfig) *Resolver {
	t.Helper()
	defs, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if names == nil {
		return NewResolver(defs, nil)
	}
	return NewResolver(defs, names.name)
}

// Distinguisher 0 is global whatever the config; an RD is named by the first
// entry that matches it, or by nothing.
func TestResolverNames(t *testing.T) {
	r := resolver(t, nil,
		config.VRFConfig{Name: "internet-mobile", RDs: []string{"65000:100"}},
		config.VRFConfig{Name: "catch-1xx", RDs: []string{"65000:1*"}},
		config.VRFConfig{Name: "internet-residential", RDs: []string{"65000:200"}})
	for _, tc := range []struct {
		rd   uint64
		want string
	}{
		{0, Global},
		{rd(t, "65000:100"), "internet-mobile"}, // first match wins over catch-1xx
		{rd(t, "65000:101"), "catch-1xx"},
		{rd(t, "65000:200"), "internet-residential"},
		{rd(t, "65000:300"), ""},
	} {
		if got := r.Name(upe1, tc.rd); got != tc.want {
			t.Errorf("Name(%s) = %q, want %q", types.FormatRD(tc.rd), got, tc.want)
		}
	}
	if got := r.Of(&types.Route{Router: upe1, PeerDistinguisher: rd(t, "65000:200")}); got != "internet-residential" {
		t.Errorf("Of = %q", got)
	}
	if got := r.OfPeer(types.PeerRef{Router: upe1}); got != Global {
		t.Errorf("OfPeer(global) = %q", got)
	}
	if got, want := r.Labels(), []string{"internet-mobile", "catch-1xx", "internet-residential", Global, Unnamed}; !slices.Equal(got, want) {
		t.Errorf("Labels = %v, want %v", got, want)
	}
	for name, want := range map[string]bool{"internet-mobile": true, Global: true, Unnamed: true, "nope": false} {
		if r.Known(name) != want {
			t.Errorf("Known(%q) = %v", name, !want)
		}
	}
	if Label("") != Unnamed || Label("x") != "x" {
		t.Error("Label")
	}
}

// With no VRFs configured, or a nil resolver, 0 is global and the rest
// unnamed.
func TestResolverEmpty(t *testing.T) {
	var nilR *Resolver
	for _, r := range []*Resolver{nilR, resolver(t, nil)} {
		if r.Name(upe1, 0) != Global || r.Name(upe1, rd(t, "65000:100")) != "" {
			t.Errorf("%v: global %q, RD %q", r, r.Name(upe1, 0), r.Name(upe1, rd(t, "65000:100")))
		}
		if !slices.Equal(r.Labels(), []string{Global, Unnamed}) || r.Known("x") || !r.Known(Global) {
			t.Errorf("labels %v", r.Labels())
		}
		r.Invalidate(upe1) // no panic
	}
}

// An entry with routers applies only on them: by address, or by sysName
// once the router's Initiation has been seen. Invalidate (the BMP listener
// calls it on Initiation) makes a new sysName apply.
func TestResolverRouters(t *testing.T) {
	names := &sysNames{m: map[netip.Addr]string{}}
	r := resolver(t, names,
		config.VRFConfig{Name: "upe-only", RDs: []string{"65000:100"}, Routers: []string{"upe-*"}},
		config.VRFConfig{Name: "by-address", RDs: []string{"65000:100"}, Routers: []string{"192.0.2.2/32"}})
	mob := rd(t, "65000:100")

	// No Initiation yet: the sysName pattern cannot match.
	if got := r.Name(upe1, mob); got != "" {
		t.Errorf("before Initiation: %q, want unnamed", got)
	}
	if got := r.Name(upe2, mob); got != "by-address" {
		t.Errorf("address pattern: %q", got)
	}
	// The name arrives; until Initiation invalidates, the cached name stays.
	names.set(upe1, "upe-1")
	if got := r.Name(upe1, mob); got != "" {
		t.Errorf("cached before Invalidate: %q", got)
	}
	r.Invalidate(upe1)
	if got := r.Name(upe1, mob); got != "upe-only" {
		t.Errorf("after Initiation: %q, want upe-only", got)
	}
	// A rename that no longer matches applies at the next Initiation.
	names.set(upe1, "pe-1")
	r.Invalidate(upe1)
	if got := r.Name(upe1, mob); got != "" {
		t.Errorf("after rename: %q, want unnamed", got)
	}
	// Invalidating one router leaves the others' names.
	names.set(upe2, "upe-2")
	r.Invalidate(upe1)
	if got := r.Name(upe2, mob); got != "by-address" {
		t.Errorf("upe2 after upe1's Invalidate: %q", got)
	}
}

func TestCompileRefusesReserved(t *testing.T) {
	for _, c := range []config.VRFConfig{
		{Name: "global", RDs: []string{"65000:1"}},
		{Name: "unnamed", RDs: []string{"65000:1"}},
		{Name: "a:b", RDs: []string{"65000:1"}},
		{Name: "ok", RDs: []string{"bad"}},
		{Name: "ok", RDs: []string{"65000:1"}, Routers: []string{"a b"}},
	} {
		if _, err := Compile([]config.VRFConfig{c}); err == nil {
			t.Errorf("Compile(%+v) accepted", c)
		}
	}
}

// Concurrent lookups and invalidations are race-free (run with -race).
func TestResolverConcurrent(t *testing.T) {
	names := &sysNames{m: map[netip.Addr]string{upe1: "upe-1"}}
	r := resolver(t, names, config.VRFConfig{Name: "m", RDs: []string{"65000:*"}, Routers: []string{"upe-*"}})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 1000 {
				if i == 0 && j%10 == 0 {
					r.Invalidate(upe1)
				}
				if got := r.Name(upe1, uint64(0x0000_fde8_00000000+j+1)); got != "m" {
					t.Errorf("Name = %q", got)
					return
				}
			}
		}()
	}
	wg.Wait()
}
