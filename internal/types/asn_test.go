package types

import "testing"

// The boundaries of RFC 6996's private ranges, and the reserved ASNs around
// them (RFC 7607, 6793, 7300, IANA 65552-131071), against RFC 5398's
// documentation ASNs, which count as public.
func TestASNClasses(t *testing.T) {
	for _, tc := range []struct {
		asn             uint32
		private, public bool
	}{
		{0, false, false},          // RFC 7607
		{1, false, true},           // first public
		{23456, false, false},      // AS_TRANS, RFC 6793
		{64495, false, true},       // last before documentation
		{64496, false, true},       // documentation (RFC 5398)
		{64511, false, true},       // documentation
		{64512, true, false},       // first 16-bit private (RFC 6996)
		{65001, true, false},       // private
		{65534, true, false},       // last 16-bit private
		{65535, false, false},      // reserved, RFC 7300
		{65536, false, true},       // documentation, 32-bit
		{65551, false, true},       // documentation
		{65552, false, false},      // IANA reserved
		{131071, false, false},     // IANA reserved, last
		{131072, false, true},      // public
		{4199999999, false, true},  // last before 32-bit private
		{4200000000, true, false},  // first 32-bit private
		{4294967294, true, false},  // last 32-bit private
		{4294967295, false, false}, // reserved, RFC 7300
	} {
		if got := IsPrivateASN(tc.asn); got != tc.private {
			t.Errorf("IsPrivateASN(%d) = %v, want %v", tc.asn, got, tc.private)
		}
		if got := IsPublicASN(tc.asn); got != tc.public {
			t.Errorf("IsPublicASN(%d) = %v, want %v", tc.asn, got, tc.public)
		}
	}
}
