package scope

// glob reports whether s matches pattern, where * matches any run of
// characters (none included) and ? any one character. Every other
// character matches itself: unlike path.Match there are no character
// classes, no escapes and no special separator, so a sysName or an RD
// value is matched as plain text.
func glob(pattern, s string) bool {
	// Iterative with one backtrack point: the last * seen and the position
	// in s it is currently assumed to have consumed up to.
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case star >= 0:
			// Let the last * consume one more character and retry.
			mark++
			p, i = star+1, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// hasWildcard reports whether s contains a glob wildcard.
func hasWildcard(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '*' || s[i] == '?' {
			return true
		}
	}
	return false
}
