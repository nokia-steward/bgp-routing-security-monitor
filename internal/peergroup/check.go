package peergroup

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
)

// Counts is how many groups set each setting, for the startup log.
type Counts struct {
	Groups, ROV, ASPA, NeighborRole, PrivateOriginAS, PrivateOriginMode int
}

// Count counts cfgs' groups and the settings they set.
func Count(cfgs []config.PeerGroupConfig) Counts {
	c := Counts{Groups: len(cfgs)}
	for _, g := range cfgs {
		if g.ROV != nil {
			c.ROV++
		}
		if g.ASPA != nil {
			c.ASPA++
		}
		if g.NeighborRole != "" {
			c.NeighborRole++
		}
		if g.PrivateOriginAS != 0 {
			c.PrivateOriginAS++
		}
		if g.PrivateOriginMode != "" {
			c.PrivateOriginMode++
		}
	}
	return c
}

// Warnings returns a warning for each group that can never supply a
// setting to any peer: it sets none, or each setting it sets is already set
// by an earlier group that matches every peer it matches, so that earlier
// group always supplies it first. It also warns about a private-origin-mode
// that no peer can use because no group sets private-origin-as. cfgs must
// have passed config validation.
//
// It is conservative: "matches every peer it matches" is decided per match
// dimension, by the values as written (VRF names, RDs and routers by equal
// text, peers by prefix containment, ASNs by range containment). A group
// it does not warn about may still be shadowed; one it warns about is.
func Warnings(cfgs []config.PeerGroupConfig) []string {
	scopes := make([]scope.Scope, len(cfgs))
	for i, c := range cfgs {
		scopes[i], _ = scope.Parse(c.Match) // validated
	}
	var out []string
	for i, g := range cfgs {
		set := settingsOf(g)
		if len(set) == 0 {
			out = append(out, fmt.Sprintf("peer group %q sets no setting (rov, aspa, neighbor-role, private-origin-as or private-origin-mode): it supplies nothing to the peers it matches", g.Name))
			continue
		}
		if scopes[i].IsZero() && (g.ROV != nil && !*g.ROV || g.ASPA != nil && !*g.ASPA) {
			out = append(out, fmt.Sprintf("peer group %q has an empty match and turns rov or aspa off: it applies to every peer", g.Name))
		}
		var by, overridden []string
		for _, s := range set {
			for j := range i {
				if slices.Contains(settingsOf(cfgs[j]), s) && covers(scopes[j], scopes[i]) {
					by = append(by, fmt.Sprintf("%s by %q", s, cfgs[j].Name))
					if have, want := valueOf(cfgs[j], s), valueOf(g, s); have != want {
						overridden = append(overridden, fmt.Sprintf("peer group %q: %s: %s never applies: earlier group %q sets %s for every peer it matches",
							g.Name, s, want, cfgs[j].Name, have))
					}
					break
				}
			}
		}
		if len(by) == len(set) {
			out = append(out, fmt.Sprintf("peer group %q never supplies a setting: %s, earlier groups that match every peer it matches",
				g.Name, strings.Join(by, ", ")))
		} else {
			out = append(out, overridden...)
		}
	}
	// private-origin-mode only matters with a private-origin-as. Whether a
	// group setting the AS can match the same peers is not decided here
	// (it would need match overlap); with none at all, it cannot.
	if c := Count(cfgs); c.PrivateOriginMode > 0 && c.PrivateOriginAS == 0 {
		for _, g := range cfgs {
			if g.PrivateOriginMode != "" {
				out = append(out, fmt.Sprintf("peer group %q sets private-origin-mode, but no peer group sets private-origin-as: the mode changes nothing", g.Name))
			}
		}
	}
	return out
}

// valueOf is the value g gives setting, one settingsOf lists.
func valueOf(g config.PeerGroupConfig, setting string) string {
	switch setting {
	case "rov":
		return strconv.FormatBool(*g.ROV)
	case "aspa":
		return strconv.FormatBool(*g.ASPA)
	default:
		return g.NeighborRole
	}
}

// settingsOf lists the settings g sets, by config key.
func settingsOf(g config.PeerGroupConfig) []string {
	var s []string
	if g.ROV != nil {
		s = append(s, "rov")
	}
	if g.ASPA != nil {
		s = append(s, "aspa")
	}
	if g.NeighborRole != "" {
		s = append(s, "neighbor-role")
	}
	if g.PrivateOriginAS != 0 {
		s = append(s, "private-origin-as")
	}
	if g.PrivateOriginMode != "" {
		s = append(s, "private-origin-mode")
	}
	return s
}

// covers reports whether every subject b matches, a matches too, judged
// dimension by dimension: a dimension a leaves empty matches anything;
// otherwise b must restrict it too, to values a's values include.
func covers(a, b scope.Scope) bool {
	return coversDim(len(a.Routers), len(b.Routers), func(i, j int) bool { return a.Routers[i].String() == b.Routers[j].String() }) &&
		coversDim(len(a.VRFs), len(b.VRFs), func(i, j int) bool { return a.VRFs[i] == b.VRFs[j] }) &&
		coversDim(len(a.RDs), len(b.RDs), func(i, j int) bool { return a.RDs[i].String() == b.RDs[j].String() }) &&
		coversDim(len(a.Peers), len(b.Peers), func(i, j int) bool {
			p, q := a.Peers[i], b.Peers[j]
			return p.Addr().Is4() == q.Addr().Is4() && p.Bits() <= q.Bits() && p.Contains(q.Addr())
		}) &&
		coversDim(len(a.PeerASNs), len(b.PeerASNs), func(i, j int) bool {
			return a.PeerASNs[i].Lo <= b.PeerASNs[j].Lo && b.PeerASNs[j].Hi <= a.PeerASNs[i].Hi
		})
}

// coversDim is covers for one dimension with na values in a and nb in b:
// a is empty, or b is not and each of b's values is within one of a's
// (within(i, j): a's value i includes b's value j).
func coversDim(na, nb int, within func(i, j int) bool) bool {
	if na == 0 {
		return true
	}
	if nb == 0 {
		return false
	}
	for j := range nb {
		ok := false
		for i := range na {
			if within(i, j) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}
