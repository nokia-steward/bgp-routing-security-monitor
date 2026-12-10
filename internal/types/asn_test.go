package types

import "testing"

func TestASNClasses(t *testing.T) {
	for _, tc := range []struct {
		asn             uint32
		private, public bool
	}{
		{0, false, false},
		{23456, false, false},
		{64496, false, true}, // documentation
		{64511, false, true},
		{64512, true, false},
		{65000, true, false},
		{65534, true, false},
		{65535, false, false},
		{65536, false, true},
		{3215, false, true},
		{4199999999, false, true},
		{4200000000, true, false},
		{4294967294, true, false},
		{4294967295, false, false},
	} {
		if got := IsPrivateASN(tc.asn); got != tc.private {
			t.Errorf("IsPrivateASN(%d) = %v, want %v", tc.asn, got, tc.private)
		}
		if got := IsPublicASN(tc.asn); got != tc.public {
			t.Errorf("IsPublicASN(%d) = %v, want %v", tc.asn, got, tc.public)
		}
	}
}
