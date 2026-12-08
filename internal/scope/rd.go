package scope

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// ParseRD reads a route distinguisher in the text types.FormatRD prints
// (RFC 4364 §4.2): "ASN:n" (type 0, a 2-byte AS and a 4-byte number),
// "IPv4:n" (type 1) or "ASNL:n" (type 2, a 4-byte AS and a 2-byte number),
// or the 0x-prefixed 16-digit hex FormatRD falls back to. An AS number above
// 65535 without the L is taken as type 2 too, as router configs write it:
// it cannot be type 0. The zero RD is refused: it is the global instance,
// named global, not an RD.
func ParseRD(s string) (uint64, error) {
	rd, err := parseRD(s)
	if err != nil {
		return 0, err
	}
	if rd == 0 {
		return 0, fmt.Errorf("invalid RD %q: the zero distinguisher is the global instance; use the VRF name global", s)
	}
	return rd, nil
}

func parseRD(s string) (uint64, error) {
	if h, ok := strings.CutPrefix(s, "0x"); ok {
		if len(h) != 16 {
			return 0, fmt.Errorf("invalid RD %q: want 0x and 16 hex digits", s)
		}
		v, err := strconv.ParseUint(h, 16, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid RD %q: want 0x and 16 hex digits", s)
		}
		return v, nil
	}
	admin, value, ok := cutLast(s, ':')
	if !ok || admin == "" || value == "" {
		return 0, fmt.Errorf("invalid RD %q: want ASN:n, IPv4:n or ASNL:n", s)
	}
	kind, adminNum, err := parseRDAdmin(admin)
	if err != nil {
		return 0, fmt.Errorf("invalid RD %q: %w", s, err)
	}
	limit := uint64(0xffff)
	if kind == 0 {
		limit = 0xffffffff
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil || n > limit {
		return 0, fmt.Errorf("invalid RD %q: the number after the colon must be 0-%d for this RD type", s, limit)
	}
	switch kind {
	case 0:
		return adminNum<<32 | n, nil
	case 1:
		return 1<<48 | adminNum<<16 | n, nil
	}
	return 2<<48 | adminNum<<16 | n, nil
}

// parseRDAdmin reads an RD's administrator part, before the colon, and
// returns its RD type and value: a 2-byte AS (type 0), an IPv4 address
// (type 1) or a 4-byte AS (type 2: written with an L, or above 65535).
func parseRDAdmin(admin string) (kind int, v uint64, err error) {
	if a, err := netip.ParseAddr(admin); err == nil {
		if !a.Is4() {
			return 0, 0, fmt.Errorf("an RD's address must be IPv4")
		}
		b := a.As4()
		return 1, uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3]), nil
	}
	num, l := strings.CutSuffix(admin, "L")
	asn, err := strconv.ParseUint(num, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("the part before the colon must be an AS number or an IPv4 address")
	}
	if l || asn > 0xffff {
		return 2, asn, nil
	}
	return 0, asn, nil
}

// canonicalAdmin returns admin as types.FormatRD prints it.
func canonicalAdmin(admin string) (string, error) {
	kind, v, err := parseRDAdmin(admin)
	if err != nil {
		return "", err
	}
	switch kind {
	case 0:
		return strconv.FormatUint(v, 10), nil
	case 1:
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String(), nil
	}
	return strconv.FormatUint(v, 10) + "L", nil
}

func cutLast(s string, sep byte) (before, after string, found bool) {
	i := strings.LastIndexByte(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

// RDPattern matches route distinguishers: one exact RD, or a glob on the
// number after the colon of FormatRD's text ("65000:1*"). Wildcards are
// allowed only there, so the administrator part, which says whose RD it
// is, is always spelt out.
type RDPattern struct {
	text  string // as configured, for messages
	exact uint64 // the RD, when not a glob
	admin string // FormatRD's administrator part, for a glob
	value string // the glob on the number
}

// ParseRDPattern reads an RD or RD pattern.
func ParseRDPattern(s string) (RDPattern, error) {
	p := RDPattern{text: s}
	admin, value, ok := cutLast(s, ':')
	if hasWildcard(admin) {
		return p, fmt.Errorf("invalid RD pattern %q: wildcards are allowed only after the colon", s)
	}
	if !ok || !hasWildcard(value) {
		rd, err := ParseRD(s)
		if err != nil {
			return p, err
		}
		p.exact = rd
		return p, nil
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; c != '*' && c != '?' && (c < '0' || c > '9') {
			return p, fmt.Errorf("invalid RD pattern %q: after the colon, want digits, * and ?", s)
		}
	}
	canon, err := canonicalAdmin(admin)
	if err != nil {
		return p, fmt.Errorf("invalid RD pattern %q: %w", s, err)
	}
	p.admin, p.value = canon, value
	return p, nil
}

// Match reports whether rd matches the pattern. The zero RD never does.
func (p RDPattern) Match(rd uint64) bool {
	if rd == 0 {
		return false
	}
	if p.admin == "" {
		return rd == p.exact
	}
	admin, value, ok := cutLast(types.FormatRD(rd), ':')
	return ok && admin == p.admin && glob(p.value, value)
}

// String returns the pattern as configured.
func (p RDPattern) String() string { return p.text }
