package cli

import (
	"strings"
	"testing"
)

// runValidate runs raven validate with args against productionAPI's server
// and resets validate's flags after, since rootCmd keeps them between runs.
func runValidate(t *testing.T, args ...string) string {
	t.Helper()
	t.Cleanup(func() {
		for _, name := range []string{"prefix", "origin-asn", "rtr"} {
			f := validateCmd.Flags().Lookup(name)
			f.Value.Set(f.DefValue) //nolint:errcheck
			f.Changed = false
		}
	})
	return runCLI(t, productionAPI(t), append([]string{"validate"}, args...)...)
}

// raven validate --origin-asn prints the verdict for the pair and the
// covering VRPs, then the routes held for the prefix with that origin.
func TestValidateOriginASN(t *testing.T) {
	out := runValidate(t, "--prefix", "94.177.129.126/32", "--origin-asn", "202744")
	t.Logf("raven validate --prefix 94.177.129.126/32 --origin-asn 202744:\n%s", out)
	for _, want := range []string{
		"ROV for 94.177.129.126/32 from AS202744: Invalid (invalid_length)\n" +
			"  prefix length /32 exceeds maxLength /24 of VRP 94.177.129.0/24 AS202744\n",
		"COVERING VRP",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	rows := map[string][]string{
		"94.176.0.0/14":   {"AS64511", "/24", "no", "no"},
		"94.177.129.0/24": {"AS202744", "/24", "yes", "no"},
	}
	var sawRoute bool
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if want, ok := rows[f[0]]; ok {
			if strings.Join(f[1:], " ") != strings.Join(want, " ") {
				t.Errorf("VRP row %q, want %v", line, want)
			}
			delete(rows, f[0])
		}
		if f[0] == "94.177.129.126/32" && len(f) > 3 && f[1] == "80.81.194.180" && f[2] == "AS202744" && f[3] == "Invalid" {
			sawRoute = true
		}
	}
	if len(rows) != 0 {
		t.Errorf("VRP rows missing: %v", rows)
	}
	if !sawRoute {
		t.Errorf("route table lacks the held route")
	}
	if strings.Index(out, "COVERING VRP") > strings.Index(out, "PEER") {
		t.Errorf("route table before the VRPs")
	}
}

// A pair no router sent still gets its verdict; the route part says no
// route has that origin.
func TestValidateOriginASNNoRoute(t *testing.T) {
	out := runValidate(t, "--prefix", "94.177.129.0/24", "--origin-asn", "202744")
	if !strings.Contains(out, "ROV for 94.177.129.0/24 from AS202744: Valid (valid)") ||
		!strings.HasSuffix(out, "no routes found for prefix 94.177.129.0/24 with origin AS202744\n") {
		t.Errorf("output:\n%s", out)
	}
	// The held route's origin is AS202744: AS64511 lists no route.
	out = runValidate(t, "--prefix", "94.177.129.126/32", "--origin-asn", "64511")
	if !strings.Contains(out, "from AS64511: Invalid (invalid_length)") ||
		!strings.HasSuffix(out, "no routes found for prefix 94.177.129.126/32 with origin AS64511\n") {
		t.Errorf("output:\n%s", out)
	}
	out = runValidate(t, "--prefix", "203.0.113.0/24", "--origin-asn", "64500")
	if !strings.Contains(out, "from AS64500: NotFound (not_found)\n  no covering VRPs found\nno covering VRPs\n") {
		t.Errorf("output:\n%s", out)
	}
}

// validate clears --prefix's host bits once, saying so first, and asks
// both the verdict and the route table for the cleared prefix, with or
// without --origin-asn. The held route is 203.0.113.0/24 from AS64500.
func TestValidateClearsHostBits(t *testing.T) {
	const note = "note: checking 203.0.113.0/24 (host bits of 203.0.113.77/24 cleared)\n"
	routeRow := func(out string) bool {
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) > 3 && f[0] == "203.0.113.0/24" && f[2] == "AS64500" && f[3] == "NotFound" {
				return true
			}
		}
		return false
	}
	out := runValidate(t, "--prefix", "203.0.113.77/24")
	if !strings.HasPrefix(out, note+"PREFIX") || !routeRow(out) {
		t.Errorf("without --origin-asn:\n%s", out)
	}
	out = runValidate(t, "--prefix", "203.0.113.77/24", "--origin-asn", "64500")
	if !strings.HasPrefix(out, note+"ROV for 203.0.113.0/24 from AS64500: NotFound (not_found)\n") || !routeRow(out) {
		t.Errorf("with --origin-asn:\n%s", out)
	}
	// No host bits, no note.
	if out = runValidate(t, "--prefix", "203.0.113.0/24"); strings.Contains(out, "note:") {
		t.Errorf("note without host bits:\n%s", out)
	}
}

// Without --origin-asn validate prints only the route table, as before.
func TestValidateWithoutOriginASN(t *testing.T) {
	out := runValidate(t, "--prefix", "94.177.129.126/32")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "PREFIX") || strings.Contains(out, "ROV for") {
		t.Errorf("output:\n%s", out)
	}
}

// The daemon's refusal of origin-asn 0 is the error.
func TestValidateRefuses(t *testing.T) {
	srv := productionAPI(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--prefix", "94.177.129.0/24", "--origin-asn", "0"}, "400 Bad Request: origin-asn must not be 0"},
	} {
		rootCmd.SetArgs(append(append([]string{"validate"}, tc.args...), "--address", strings.TrimPrefix(srv.URL, "http://")))
		err := rootCmd.Execute()
		rootCmd.SetArgs(nil)
		for _, name := range []string{"prefix", "origin-asn", "rtr"} {
			f := validateCmd.Flags().Lookup(name)
			f.Value.Set(f.DefValue) //nolint:errcheck
			f.Changed = false
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %q", tc.args, err, tc.want)
		}
	}
}
