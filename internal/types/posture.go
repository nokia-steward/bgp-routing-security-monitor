package types

// postures is every SecurityPosture, best to worst. It is the one list:
// metric label values, the order raven status and raven audit print
// postures in, the posture values events rules accept, and the audit's
// worst-posture rank all come from it. A new posture goes here
// (TestPostureListComplete fails until it does).
var postures = [...]SecurityPosture{
	PostureSecured,
	PostureOriginOnly,
	PosturePathOnly,
	PostureUnverified,
	PostureNotEvaluated,
	PosturePending,
	PosturePathSuspect,
	PostureOriginInvalid,
}

// Postures returns every posture, best to worst. The slice is a copy.
func Postures() []SecurityPosture {
	out := postures
	return out[:]
}

// PostureStrings returns every posture as a string, best to worst: label
// values and the like.
func PostureStrings() []string {
	out := make([]string, len(postures))
	for i, p := range postures {
		out[i] = string(p)
	}
	return out
}

// PostureRank is p's index in Postures: 0 for the best, higher is worse.
// It is -1 for a value that is not a posture.
func PostureRank(p SecurityPosture) int {
	for i, q := range postures {
		if q == p {
			return i
		}
	}
	return -1
}

// IsPosture reports whether p is one of the postures.
func IsPosture(p SecurityPosture) bool { return PostureRank(p) >= 0 }

// PostureOf is r's posture where postures are read or counted: pending for
// a route not validated yet, whose SecurityPosture is empty.
func PostureOf(r *Route) SecurityPosture {
	if r.SecurityPosture == "" {
		return PosturePending
	}
	return r.SecurityPosture
}
