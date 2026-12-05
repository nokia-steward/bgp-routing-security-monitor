package impact

import "github.com/nokia-steward/bgp-routing-security-monitor/internal/types"

// ROVStateName is a ROV state as impact records name it: snake_case.
func ROVStateName(s types.ROVState) string {
	switch s {
	case types.ROVValid:
		return "valid"
	case types.ROVInvalid:
		return "invalid"
	case types.ROVNotFound:
		return "not_found"
	}
	return "not_evaluated"
}

// ASPAStateName is an ASPA state as impact records name it: snake_case.
func ASPAStateName(s types.ASPAState) string {
	switch s {
	case types.ASPAValid:
		return "valid"
	case types.ASPAInvalid:
		return "invalid"
	case types.ASPAUnknown:
		return "unknown"
	case types.ASPAUnverifiable:
		return "unverifiable"
	}
	return "not_evaluated"
}

// transitionsOf lists the dimensions in which a route's state changed from
// old to upd: ROV, ASPA, posture.
func transitionsOf(old, upd *types.Route) []transKey {
	var out []transKey
	if old.ROV.State != upd.ROV.State {
		out = append(out, transKey{DimensionROV, ROVStateName(old.ROV.State), ROVStateName(upd.ROV.State)})
	}
	if old.ASPA.State != upd.ASPA.State {
		out = append(out, transKey{DimensionASPA, ASPAStateName(old.ASPA.State), ASPAStateName(upd.ASPA.State)})
	}
	if old.SecurityPosture != upd.SecurityPosture {
		out = append(out, transKey{DimensionPosture, string(old.SecurityPosture), string(upd.SecurityPosture)})
	}
	return out
}

// Classify puts one route's change in its classes: each count is 0 or 1.
func Classify(old, upd *types.Route) Classes {
	ro, ru := old.ROV.State, upd.ROV.State
	ao, au := old.ASPA.State, upd.ASPA.State
	var c Classes
	if (ro == types.ROVValid || ro == types.ROVInvalid) && ru == types.ROVNotFound ||
		(ao == types.ASPAValid || ao == types.ASPAInvalid) && au == types.ASPAUnknown {
		c.CoverageLost = 1
	}
	if ru == types.ROVInvalid && ro != types.ROVInvalid || au == types.ASPAInvalid && ao != types.ASPAInvalid {
		c.NewlyInvalid = 1
	}
	if ro == types.ROVNotFound && ru == types.ROVValid || ao == types.ASPAUnknown && au == types.ASPAValid {
		c.CoverageGained = 1
	}
	if ro == types.ROVInvalid && ru == types.ROVValid || ao == types.ASPAInvalid && au == types.ASPAValid {
		c.InvalidCleared = 1
	}
	return c
}
