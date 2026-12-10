package types

// IsPrivateASN reports whether asn is in a private-use range (RFC 6996):
// 64512-65534 or 4200000000-4294967294.
func IsPrivateASN(asn uint32) bool {
	return (asn >= 64512 && asn <= 65534) || (asn >= 4200000000 && asn <= 4294967294)
}

// IsPublicASN reports whether asn can originate routes on the Internet:
// not private, and not 0 (RFC 7607), AS_TRANS 23456 (RFC 6793), or the
// last AS of each range, 65535 and 4294967295 (RFC 7300). Documentation
// ASNs (RFC 5398) count as public, so that labs can use them.
func IsPublicASN(asn uint32) bool {
	switch asn {
	case 0, 23456, 65535, 4294967295:
		return false
	}
	return !IsPrivateASN(asn)
}
