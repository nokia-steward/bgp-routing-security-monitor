package server

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/api"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/bmp/bmptest"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/rtrtest"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// BGP Role capability values (RFC 9234 §4.1).
var (
	roleProvider = []byte{0}
	roleRS       = []byte{1}
	roleRSClient = []byte{2}
	roleCustomer = []byte{3}
	rolePeer     = []byte{4}
)

// logLines returns the lines of log that contain substr.
func logLines(log *syncBuffer, substr string) (out []string) {
	for _, l := range strings.Split(log.String(), "\n") {
		if strings.Contains(l, substr) {
			out = append(out, l)
		}
	}
	return out
}

func autoProcedure(c *config.Config) { c.Validation.ASPADefaultProcedure = "auto" }

func rolePeerAt(addr string, asn uint32, local, remote []byte) bmptest.Peer {
	a := netip.MustParseAddr(addr)
	return bmptest.Peer{Addr: a, ASN: asn, BGPID: a, LocalRole: local, RemoteRole: remote}
}

// peerRoute returns the table's route for prefix from the peer at addr.
func (h *e2e) peerRoute(p netip.Prefix, addr netip.Addr) *types.Route {
	for _, r := range h.s.table.GetByPrefix(p) {
		if r.PeerAddr == addr {
			return r
		}
	}
	return nil
}

// AS64510's only provider is AS64500: a path to it through AS64511 leaks.
var roleASPAs = []rtrtest.ASPASet{{Customer: 64510, Providers: []uint32{64500}}}

// With aspa-default-procedure auto, each session's BGP Roles choose the
// procedure its routes are verified with, from the OPENs in its Peer Up on.
func TestE2EBGPRoleProcedure(t *testing.T) {
	h := startE2E(t, e2eConfig{aspas: roleASPAs, config: autoProcedure})
	h.ready()
	prefix := netip.MustParsePrefix("203.0.113.0/24")
	for _, tc := range []struct {
		name         string
		peer         bmptest.Peer
		proc, source string
	}{
		{"both, provider", rolePeerAt("198.18.0.2", 64502, roleCustomer, roleProvider), "downstream", "bgp-role"},
		{"both, customer", rolePeerAt("198.18.0.3", 64503, roleProvider, roleCustomer), "upstream", "bgp-role"},
		{"both, peer", rolePeerAt("198.18.0.4", 64504, rolePeer, rolePeer), "upstream", "bgp-role"},
		{"both, route server", rolePeerAt("198.18.0.5", 64505, roleRSClient, roleRS), "upstream", "bgp-role"},
		{"ours only, provider", rolePeerAt("198.18.0.6", 64506, roleCustomer, nil), "downstream", "bgp-role"},
		{"ours only, rs-client", rolePeerAt("198.18.0.7", 64507, roleRS, nil), "upstream", "bgp-role"},
		{"theirs only, provider", rolePeerAt("198.18.0.8", 64508, nil, roleProvider), "upstream", "default"},
		{"theirs only, customer", rolePeerAt("198.18.0.13", 64513, nil, roleCustomer), "upstream", "bgp-role"},
		{"none", rolePeerAt("198.18.0.9", 64509, nil, nil), "upstream", "default"},
		{"invalid", rolePeerAt("198.18.0.10", 64520, nil, []byte{9}), "upstream", "default"},
		{"claims to be our provider's provider", rolePeerAt("198.18.0.11", 64521, roleProvider, roleProvider), "upstream", "bgp-role"},
		{"ibgp", rolePeerAt("198.18.0.12", h.feed.LocalASN, roleCustomer, roleProvider), "upstream", "default"},
	} {
		h.feed.PeerUp(tc.peer)
		h.feed.Announce(tc.peer, bmptest.Route{Prefix: prefix, ASPath: []uint32{tc.peer.ASN, 64511, 64510}})
		var r *types.Route
		waitUntil(t, tc.name+"'s route", func() bool { r = h.peerRoute(prefix, tc.peer.Addr); return r != nil })
		if r.ASPA.Procedure.String() != tc.proc || r.ASPA.ProcedureSource.String() != tc.source {
			t.Errorf("%s: %s from %s, want %s from %s", tc.name, r.ASPA.Procedure, r.ASPA.ProcedureSource, tc.proc, tc.source)
		}
		if invalid := r.ASPA.State == types.ASPAInvalid; invalid != (tc.proc == "upstream") {
			t.Errorf("%s: ASPA %s (%s) with the %s procedure", tc.name, r.ASPA.State, r.ASPA.Reason, tc.proc)
		}
	}

	// A session that comes back with other roles: its routes follow.
	p := rolePeerAt("198.18.0.2", 64502, roleProvider, roleCustomer)
	h.feed.PeerDown(p)
	h.feed.PeerUp(p)
	h.feed.Announce(p, bmptest.Route{Prefix: prefix, ASPath: []uint32{64502, 64511, 64510}})
	waitUntil(t, "the route verified by the new role", func() bool {
		r := h.peerRoute(prefix, p.Addr)
		return r != nil && r.ASPA.Procedure == types.ASPAUpstream && r.ASPA.ProcedureSource == types.ASPASourceBGPRole
	})

	// Two peers with one address, in VRFs the router reports as global (FRR
	// 10.2.5), share one peer entry: the second's role is not the first's.
	customer, transit := rolePeerAt("198.18.0.30", 64530, roleProvider, roleCustomer), rolePeerAt("198.18.0.30", 64531, roleCustomer, roleProvider)
	h.feed.PeerUp(customer)
	h.feed.PeerUp(transit)
	h.feed.Announce(customer, bmptest.Route{Prefix: prefix, ASPath: []uint32{64530, 64511, 64510}})
	waitUntil(t, "the first peer's route", func() bool { return h.peerRoute(prefix, customer.Addr) != nil })
	if r := h.peerRoute(prefix, customer.Addr); r.NeighborRole != types.RoleNone || r.ASPA.State != types.ASPAInvalid {
		t.Errorf("a route of AS64530 with the peer entry of AS64531: role %q, ASPA %s; want none, and the leak found", r.NeighborRole, r.ASPA.State)
	}

	// The role survives an RTR update's revalidation, and a claim to be a
	// provider still does not count.
	h.rtrUpdate(rtrtest.Delta{AnnounceASPAs: []rtrtest.ASPASet{{Customer: 64511, Providers: []uint32{64500}}}})
	if r := h.peerRoute(prefix, netip.MustParseAddr("198.18.0.6")); r.ASPA.Procedure != types.ASPADownstream || r.ASPA.ProcedureSource != types.ASPASourceBGPRole {
		t.Errorf("after revalidation: %s from %s, want downstream from bgp-role", r.ASPA.Procedure, r.ASPA.ProcedureSource)
	}
	if r := h.peerRoute(prefix, netip.MustParseAddr("198.18.0.8")); r.ASPA.Procedure != types.ASPAUpstream || r.ASPA.ProcedureSource != types.ASPASourceDefault {
		t.Errorf("claimed provider after revalidation: %s from %s, want upstream from default", r.ASPA.Procedure, r.ASPA.ProcedureSource)
	}
}

// Routes restored from a snapshot are verified by the role their session
// had, before the router connects again: without it, auto would call a
// provider's routes leaks after every restart.
func TestE2EBGPRoleRestored(t *testing.T) {
	dir := t.TempDir()
	prefix := netip.MustParsePrefix("203.0.113.0/24")
	provider := rolePeerAt("198.18.0.2", 64502, roleCustomer, roleProvider)
	h := startE2E(t, e2eConfig{aspas: roleASPAs, config: autoProcedure, snapshotDir: dir})
	h.ready()
	h.feed.PeerUp(provider)
	h.feed.Announce(provider, bmptest.Route{Prefix: prefix, ASPath: []uint32{64502, 64511, 64510}})
	waitUntil(t, "the route", func() bool { return h.peerRoute(prefix, provider.Addr) != nil })
	h.stop()

	h = startE2E(t, e2eConfig{aspas: roleASPAs, config: autoProcedure, snapshotDir: dir})
	h.ready()
	var r *types.Route
	waitUntil(t, "the restored route's verification", func() bool {
		r = h.peerRoute(prefix, provider.Addr)
		return r != nil && r.ASPA.ProcedureSource != types.ASPASourceDefault
	})
	if !r.Stale || r.NeighborRole != types.RoleProvider || r.ASPA.Procedure != types.ASPADownstream || r.ASPA.State == types.ASPAInvalid {
		t.Errorf("restored: stale %t, role %q, %s, ASPA %s (%s); want a stale route verified downstream", r.Stale, r.NeighborRole, r.ASPA.Procedure, r.ASPA.State, r.ASPA.Reason)
	}
}

// A peer configured with another neighbor-role than its BGP Roles give is
// logged once per session, marked in the peers API and counted in a gauge
// that goes back to 0; the configured role still sets the procedure.
func TestE2ERoleMismatch(t *testing.T) {
	log := &syncBuffer{}
	h := startE2E(t, e2eConfig{log: log, aspas: roleASPAs, config: func(c *config.Config) {
		autoProcedure(c)
		c.Validation.ASPAPeers = []config.ASPAPeer{{Address: "198.18.0.2", NeighborRole: "customer"}, {Address: "198.18.0.3", NeighborRole: "customer"}}
	}})
	h.ready()
	wrong := rolePeerAt("198.18.0.2", 64502, roleCustomer, roleProvider)
	right := rolePeerAt("198.18.0.3", 64503, roleProvider, roleCustomer)
	oursOnly := rolePeerAt("198.18.0.4", 64504, rolePeer, nil)
	theirsOnly := rolePeerAt("198.18.0.5", 64505, nil, rolePeer)
	invalid := rolePeerAt("198.18.0.6", 64506, roleProvider, roleProvider)
	ibgp := rolePeerAt("198.18.0.7", h.feed.LocalASN, nil, nil)
	locRIB := bmptest.Peer{Addr: netip.IPv4Unspecified(), ASN: h.feed.LocalASN, BGPID: h.feed.LocalID, Type: types.PeerTypeLocRIB}
	prefix := netip.MustParsePrefix("203.0.113.0/24")
	for _, p := range []bmptest.Peer{wrong, right, oursOnly, theirsOnly, invalid, ibgp, locRIB} {
		h.feed.PeerUp(p)
	}
	for range 3 {
		h.feed.Announce(wrong, bmptest.Route{Prefix: prefix, ASPath: []uint32{64502, 64511, 64510}})
	}
	waitUntil(t, "the route", func() bool { return h.peerRoute(prefix, wrong.Addr) != nil })
	if r := h.peerRoute(prefix, wrong.Addr); r.ASPA.ProcedureSource != types.ASPASourceConfigAddress || r.ASPA.Procedure != types.ASPAUpstream {
		t.Errorf("procedure %s from %s, want upstream from config-address", r.ASPA.Procedure, r.ASPA.ProcedureSource)
	}

	const warn = "the neighbor-role configured for a peer is not the one its BGP Roles give"
	lines := logLines(log, warn)
	if len(lines) != 1 {
		t.Fatalf("%d warnings, want 1: %q", len(lines), lines)
	}
	for _, want := range []string{"level=WARN", "router=e2e-router", "peer=198.18.0.2", "asn=64502", "configured=customer", "source=config-address", "negotiated=provider"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("warning lacks %s: %s", want, lines[0])
		}
	}

	for _, p := range h.status().BMP {
		if p.Addr != "198.18.0.2" {
			if p.RoleMismatch != nil {
				t.Errorf("peer %s has role_mismatch %+v", p.Addr, p.RoleMismatch)
			}
			continue
		}
		if want := (api.RoleMismatchResponse{Configured: "customer", Source: "config-address", Negotiated: "provider"}); p.RoleMismatch == nil || *p.RoleMismatch != want {
			t.Errorf("role_mismatch %+v, want %+v", p.RoleMismatch, want)
		}
	}

	check := func(when string, mismatches float64, sessions map[string]float64) {
		t.Helper()
		h.s.updateRoleMetrics()
		if got := gaugeValue(t, "raven_bgp_role_mismatch", map[string]string{"router": "e2e-router", "configured": "customer", "negotiated": "provider"}); got != mismatches {
			t.Errorf("%s: raven_bgp_role_mismatch %v, want %v", when, got, mismatches)
		}
		for state, want := range sessions {
			if got := gaugeValue(t, "raven_bgp_role_sessions", map[string]string{"router": "e2e-router", "state": state}); got != want {
				t.Errorf("%s: raven_bgp_role_sessions{state=%q} %v, want %v", when, state, got, want)
			}
		}
	}
	if n := len(logLines(log, "BGP Roles that do not correspond")); n != 1 {
		t.Errorf("%d warnings about a pair of roles that do not correspond, want 1 (198.18.0.6)", n)
	}

	// None is the harness's own peer. iBGP and Loc-RIB are not counted.
	check("up", 1, map[string]float64{"both": 2, "local": 1, "remote": 1, "none": 1, "invalid": 1})
	peers := func() int { return len(h.s.bmpListen.GetPeers()) }
	h.feed.PeerDown(wrong)
	waitUntil(t, "the Peer Down", func() bool {
		for _, p := range h.s.bmpListen.GetPeers() {
			if p.Addr == wrong.Addr && p.State == "up" {
				return false
			}
		}
		return true
	})
	check("after Peer Down", 0, map[string]float64{"both": 1, "local": 1})

	// A new session logs again.
	h.feed.PeerUp(wrong)
	waitUntil(t, "a second warning", func() bool { return len(logLines(log, warn)) == 2 })
	check("up again", 1, map[string]float64{"both": 2})
	h.feed.Close()
	waitUntil(t, "the BMP session's end", func() bool { return peers() == 0 })
	check("after the BMP session", 0, map[string]float64{"both": 0, "local": 0, "remote": 0, "none": 0, "invalid": 0})
}

// A neighbor that alone says it is a provider does not choose the procedure,
// but its claim still shows up when it contradicts the config.
func TestE2ERoleMismatchWithClaimedProvider(t *testing.T) {
	h := startE2E(t, e2eConfig{aspas: roleASPAs, config: func(c *config.Config) {
		autoProcedure(c)
		c.Validation.ASPAPeers = []config.ASPAPeer{{Address: "198.18.0.2", NeighborRole: "customer"}}
	}})
	h.ready()
	h.feed.PeerUp(rolePeerAt("198.18.0.2", 64502, nil, roleProvider))
	want := api.RoleMismatchResponse{Configured: "customer", Source: "config-address", Negotiated: "provider"}
	waitUntil(t, "the peer's role_mismatch", func() bool {
		for _, p := range h.status().BMP {
			if p.Addr == "198.18.0.2" && p.RoleMismatch != nil {
				return *p.RoleMismatch == want
			}
		}
		return false
	})
	h.s.updateRoleMetrics()
	if got := gaugeValue(t, "raven_bgp_role_sessions", map[string]string{"router": "e2e-router", "state": "remote"}); got != 1 {
		t.Errorf("raven_bgp_role_sessions{state=remote} %v, want 1", got)
	}
}
