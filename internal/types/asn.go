package types

// IsPrivateASN reports whether asn is in a private-use range (RFC 6996 §5):
// 64512-65534 (16-bit) or 4200000000-4294967294 (32-bit). The last AS of
// each range, 65535 and 4294967295, is reserved (RFC 7300), not private:
// routers that remove private ASes leave it in the path.
func IsPrivateASN(asn uint32) bool {
	return (asn >= 64512 && asn <= 65534) || (asn >= 4200000000 && asn <= 4294967294)
}

// IsPublicASN reports whether asn can be a route's origin on the Internet:
// not private, and not reserved: 0 (RFC 7607), AS_TRANS 23456 (RFC 6793),
// 65535 and 4294967295 (RFC 7300), or the IANA-reserved 65552-131071.
// The documentation ASNs 64496-64511 and 65536-65551 (RFC 5398) count as
// public, so that labs and examples can use them.
func IsPublicASN(asn uint32) bool {
	switch {
	case asn == 0, asn == 23456, asn == 65535, asn == 4294967295:
		return false
	case asn >= 65552 && asn <= 131071:
		return false
	}
	return !IsPrivateASN(asn)
}
