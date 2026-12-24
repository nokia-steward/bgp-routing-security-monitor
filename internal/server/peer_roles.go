package server

import (
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/bmp"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/metrics"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation"
)

// roleMismatch compares p's configured neighbor-role with its BGP Roles.
func (s *Server) roleMismatch(p bmp.Peer) (validation.RoleMismatch, bool) {
	return s.engine.RoleMismatch(types.NewPeerRef(p.Router, p.Distinguisher, p.Addr), p.ASN, p.NeighborRole())
}

// warnRoleMismatch logs, once per session (on its Peer Up), a configured
// neighbor-role that is not the one the session's BGP Roles give.
func (s *Server) warnRoleMismatch(p bmp.Peer) {
	m, ok := s.roleMismatch(p)
	if !ok {
		return
	}
	s.log.Warn("the neighbor-role configured for a peer is not the one its BGP Roles give; ASPA verification uses the configured one",
		"router", p.SysName, "peer", p.Addr, "peer_distinguisher", types.FormatRD(p.Distinguisher), "asn", p.ASN,
		"configured", m.Configured, "source", m.Source.String(), "peer_group", m.Group,
		"negotiated", m.Negotiated.String(), "local_role", p.LocalRole.String(), "remote_role", p.RemoteRole.String())
}

// roleMismatchKey is a raven_bgp_role_mismatch label set.
type roleMismatchKey struct{ router, configured, negotiated string }

// updateRoleMetrics refreshes the BGP Role gauges from the peers that are up.
// A series that exists already is set to 0 when nothing counts in it any
// more, rather than removed (see updateRouteMetrics).
func (s *Server) updateRoleMetrics() {
	s.roleMu.Lock()
	defer s.roleMu.Unlock()
	for r := range s.roleRouters {
		s.roleRouters[r] = map[string]int{}
	}
	for k := range s.roleMismatches {
		s.roleMismatches[k] = 0
	}
	for _, p := range s.bmpListen.GetPeers() {
		if p.State != "up" || p.PeerType == types.PeerTypeLocRIB || p.ASN == p.LocalASN {
			continue // RFC 9234 defines roles for eBGP sessions only
		}
		if s.roleRouters[p.SysName] == nil {
			s.roleRouters[p.SysName] = map[string]int{}
		}
		s.roleRouters[p.SysName][roleState(p.LocalRole, p.RemoteRole)]++
		if m, ok := s.roleMismatch(p); ok {
			s.roleMismatches[roleMismatchKey{p.SysName, m.Configured, m.Negotiated.String()}]++
		}
	}
	for router, n := range s.roleRouters {
		for _, state := range metrics.BGPRoleStates {
			metrics.BGPRoleSessions.WithLabelValues(router, state).Set(float64(n[state]))
		}
	}
	for k, n := range s.roleMismatches {
		metrics.BGPRoleMismatch.WithLabelValues(k.router, k.configured, k.negotiated).Set(float64(n))
	}
}

// roleState is the raven_bgp_role_sessions state of a session.
func roleState(local, remote types.BGPRole) string {
	switch {
	case local == types.RoleInvalid || remote == types.RoleInvalid:
		return metrics.BGPRoleStateInvalid
	case local == types.RoleNone && remote == types.RoleNone:
		return metrics.BGPRoleStateNone
	case remote == types.RoleNone:
		return metrics.BGPRoleStateLocal
	case local == types.RoleNone:
		return metrics.BGPRoleStateRemote
	case local.Counterpart() != remote:
		return metrics.BGPRoleStateInvalid
	}
	return metrics.BGPRoleStateBoth
}
