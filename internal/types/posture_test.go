package types

import "testing"

// Gap 11: DerivePosture gives ComputePosture's posture with the row, the
// states read and the substitutions, for every pair of states.
func TestDerivePosture(t *testing.T) {
	rovs := []ROVState{ROVNotEvaluated, ROVValid, ROVInvalid, ROVNotFound}
	aspas := []ASPAState{ASPANotEvaluated, ASPAValid, ASPAInvalid, ASPAUnknown, ASPAUnverifiable}
	wantRow := map[[2]string]int{}
	for _, a := range aspas {
		wantRow[[2]string{"Invalid", a.String()}] = 1
	}
	for k, v := range map[[2]string]int{
		{"Valid", "Valid"}: 2, {"Valid", "Unknown"}: 3, {"Valid", "Unverifiable"}: 3, {"Valid", "Invalid"}: 4,
		{"NotFound", "Valid"}: 5, {"NotFound", "Invalid"}: 6, {"NotFound", "Unknown"}: 7, {"NotFound", "Unverifiable"}: 7,
	} {
		wantRow[k] = v
	}
	for _, r := range rovs {
		for _, a := range aspas {
			d := DerivePosture(r, a)
			// ROV NotEvaluated is read as NotFound only for a leak (ASPA
			// Invalid); otherwise it is row 8, not-evaluated.
			notEval := r == ROVNotEvaluated && a != ASPAInvalid
			if d.ROVSubstituted != (r == ROVNotEvaluated && !notEval) || d.ASPASubstituted != (a == ASPANotEvaluated) {
				t.Errorf("%s/%s: substitutions %v/%v", r, a, d.ROVSubstituted, d.ASPASubstituted)
			}
			if (r == ROVNotEvaluated && !notEval && d.ROV != ROVNotFound) || (a == ASPANotEvaluated && d.ASPA != ASPAUnknown) {
				t.Errorf("%s/%s: read as %s/%s", r, a, d.ROV, d.ASPA)
			}
			if notEval {
				if d.Row != 8 || d.Posture != PostureNotEvaluated || d.ROV != ROVNotEvaluated {
					t.Errorf("%s/%s: %+v, want row 8 not-evaluated", r, a, d)
				}
				if d.Posture != ComputePosture(r, a) {
					t.Errorf("%s/%s: %s, ComputePosture %s", r, a, d.Posture, ComputePosture(r, a))
				}
				continue
			}
			if want := wantRow[[2]string{d.ROV.String(), d.ASPA.String()}]; d.Row != want {
				t.Errorf("%s/%s (read %s/%s): row %d, want %d", r, a, d.ROV, d.ASPA, d.Row, want)
			}
			if d.Posture != ComputePosture(r, a) {
				t.Errorf("%s/%s: %s, ComputePosture %s", r, a, d.Posture, ComputePosture(r, a))
			}
		}
	}
	if d := DerivePosture(ROVValid, ASPAInvalid); d.Posture != PosturePathSuspect || d.Row != 4 {
		t.Errorf("leak: %+v", d)
	}
}

// Gap 5: the reserved procedure sources have their label names.
func TestReservedProcedureSources(t *testing.T) {
	for s, want := range map[ASPAProcedureSource]string{
		ASPASourceDefault: "default", ASPASourceConfigAddress: "config-address", ASPASourceConfigASN: "config-asn",
		ASPASourcePeerGroup: "peer-group", ASPASourceBGPRole: "bgp-role",
	} {
		if got := s.String(); got != want {
			t.Errorf("%d: %q, want %q", s, got, want)
		}
	}
}
