package cli

import (
	"strings"
	"testing"
)

// raven config check prints the peer-group warnings raven serve logs at
// startup, and still passes: they are warnings.
func TestConfigCheckPeerGroupWarnings(t *testing.T) {
	out, path, err := runRaven(t, `vrfs:
  - name: internet-mobile
    rds: ["65000:100"]
peer-groups:
  - name: all
    rov: true
  - name: mobile
    match: {vrfs: [internet-mobile]}
    rov: false
  - name: label-only
    match: {vrfs: [internet-mobile]}
`, "config", "check")
	if err != nil {
		t.Fatalf("config check = %v, want exit 0 with warnings:\n%s", err, out)
	}
	want := []string{
		path + `: warning: peer group "mobile" never supplies a setting: rov by "all"`,
		path + `: warning: peer group "label-only" sets no setting`,
		path + ": OK, 2 warnings",
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != len(want) {
		t.Fatalf("output:\n%s\nwant %d lines", out, len(want))
	}
	for i, w := range want {
		if !strings.HasPrefix(lines[i], w) {
			t.Errorf("line %d = %q, want it to start with %q", i, lines[i], w)
		}
	}
}

// A config whose peer groups each supply a setting (Antoine's mobile
// example) gets no warning.
func TestConfigCheckPeerGroupsClean(t *testing.T) {
	out, path, err := runRaven(t, `vrfs:
  - name: internet-mobile
    rds: ["65000:100"]
peer-groups:
  - name: mobile-no-rov
    match: {vrfs: [internet-mobile]}
    rov: false
  - name: mobile-customers
    match: {vrfs: [internet-mobile], peers: ["10.20.0.0/16"]}
    neighbor-role: customer
`, "config", "check")
	if err != nil || strings.TrimSpace(out) != path+": OK" {
		t.Errorf("config check = %v, output %q; want %q", err, out, path+": OK")
	}
}
