package snapshot_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// A route keeps the neighbor's role on its session. A route without one
// writes no field, as in snapshots from before it existed, which read back
// without a role; so does a role this RAVEN does not know.
func TestSnapshotNeighborRole(t *testing.T) {
	w, r, dir := newWriterReader(t, testVersion)
	roles := []types.BGPRole{types.RoleNone, types.RoleProvider, types.RoleRS, types.RoleRSClient, types.RoleCustomer, types.RolePeer}
	var routes []*types.Route
	for i, role := range roles {
		rt := syntheticRoute(i)
		rt.NeighborRole = role
		routes = append(routes, rt)
	}
	if err := w.WriteRoutes(routes); err != nil {
		t.Fatal(err)
	}
	check := func(want []types.BGPRole) {
		t.Helper()
		got, err := r.ReadRoutes()
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(want) {
			t.Fatalf("%d routes, want %d", len(got), len(want))
		}
		for i, rt := range got {
			if rt.NeighborRole != want[i] {
				t.Errorf("route %d: role %q, want %q", i, rt.NeighborRole, want[i])
			}
		}
	}
	check(roles)

	path := filepath.Join(dir, "routes.snap")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(data, []byte(`"neighbor_role"`)); n != len(roles)-1 {
		t.Fatalf("%d neighbor_role fields, want %d: none for a route without a role", n, len(roles)-1)
	}
	data = bytes.Replace(data, []byte(`"neighbor_role":"provider"`), []byte(`"neighbor_role":"of a later release"`), 1)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	check(append([]types.BGPRole{types.RoleNone, types.RoleNone}, roles[2:]...))
}
