package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestPeerGroupsFromYAML(t *testing.T) {
	cfg := loadYAML(t, `
vrfs:
  - name: internet-mobile
    rds: ["65000:100"]
peer-groups:
  - name: dia-customers
    match:
      routers: ["upe-*"]
      vrfs: [global]
      peers: ["10.20.0.0/16"]
      asns: ["64512-65534", 65001] # a bare number reads as a string
    rov: true
    aspa: true
    neighbor-role: customer
    private-origin-as: 3215
  - name: vpn-default-only
    match:
      vrfs: [internet-mobile]
    rov: false
    aspa: false
  - name: everything-else
`)
	if len(cfg.PeerGroups) != 3 {
		t.Fatalf("peer-groups = %+v", cfg.PeerGroups)
	}
	dia, vpn, rest := cfg.PeerGroups[0], cfg.PeerGroups[1], cfg.PeerGroups[2]
	if dia.Name != "dia-customers" || len(dia.Match.Routers) != 1 || len(dia.Match.Peers) != 1 ||
		len(dia.Match.ASNs) != 2 || dia.ROV == nil || !*dia.ROV || dia.ASPA == nil || !*dia.ASPA ||
		dia.NeighborRole != "customer" || dia.PrivateOriginAS != 3215 {
		t.Errorf("dia-customers = %+v", dia)
	}
	if vpn.ROV == nil || *vpn.ROV || vpn.ASPA == nil || *vpn.ASPA {
		t.Errorf("vpn-default-only rov/aspa = %v/%v, want false/false", vpn.ROV, vpn.ASPA)
	}
	// Unset settings stay nil, so the global validation.* values apply.
	if rest.ROV != nil || rest.ASPA != nil || rest.NeighborRole != "" || rest.PrivateOriginAS != 0 {
		t.Errorf("everything-else = %+v, want nothing set", rest)
	}
}

func TestPeerGroupsValidation(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, want string
	}{
		{"empty name", "peer-groups:\n  - rov: false\n", "invalid name"},
		{"colon in name", "peer-groups:\n  - name: \"a:b\"\n", "invalid name"},
		{"duplicate", "peer-groups:\n  - name: a\n  - name: a\n", "duplicate name"},
		{"match uses peer-groups", "peer-groups:\n  - name: a\n    match:\n      peer-groups: [b]\n", "may not use peer-groups"},
		{"unknown vrf", "peer-groups:\n  - name: a\n    match:\n      vrfs: [internet]\n", "unknown VRF \"internet\""},
		{"bad peer", "peer-groups:\n  - name: a\n    match:\n      peers: [\"10.0.0.0/33\"]\n", "peers:"},
		{"bad asn range", "peer-groups:\n  - name: a\n    match:\n      asns: [\"65000-64000\"]\n", "asns:"},
		{"bad role", "peer-groups:\n  - name: a\n    neighbor-role: upstream\n", "invalid neighbor-role"},
		{"private substitute", "peer-groups:\n  - name: a\n    private-origin-as: 65000\n", "must be a public AS number"},
		{"as_trans substitute", "peer-groups:\n  - name: a\n    private-origin-as: 23456\n", "must be a public AS number"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			viper.SetConfigType("yaml")
			if err := viper.ReadConfig(strings.NewReader(tc.yaml)); err != nil {
				t.Fatal(err)
			}
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

// global and unnamed need no vrfs entry.
func TestPeerGroupsReservedVRFs(t *testing.T) {
	cfg := loadYAML(t, "peer-groups:\n  - name: a\n    match:\n      vrfs: [global, unnamed]\n")
	if len(cfg.PeerGroups) != 1 {
		t.Errorf("peer-groups = %+v", cfg.PeerGroups)
	}
}

func TestPeerGroupsUnknownKey(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(strings.NewReader("peer-groups:\n  - name: a\n    match:\n      peer: [\"10.0.0.1\"]\n")); err != nil {
		t.Fatal(err)
	}
	_, err := Load()
	var uk *UnknownKeysError
	switch {
	case errors.As(err, &uk):
		if len(uk.Keys) != 1 || uk.Keys[0].Path != "peer-groups[0].match.peer" {
			t.Errorf("unknown keys %v, want peer-groups[0].match.peer", uk.Keys)
		}
	case err == nil || !strings.Contains(err.Error(), "peer"):
		t.Errorf("Load = %v, want peer-groups[0].match.peer refused", err)
	}
}

func TestDeprecationsASPAPeers(t *testing.T) {
	cfg := loadYAML(t, `
validation:
  aspa-peers:
    - address: 192.0.2.1
      neighbor-role: provider
    - asn: 64500
      neighbor-role: customer
`)
	d := cfg.Deprecations()
	if len(d) != 2 {
		t.Fatalf("Deprecations = %q, want 2", d)
	}
	if !strings.Contains(d[0], `peers: ["192.0.2.1"]`) || !strings.Contains(d[0], "neighbor-role: provider") {
		t.Errorf("Deprecations[0] = %q", d[0])
	}
	if !strings.Contains(d[1], `asns: ["64500"]`) || !strings.Contains(d[1], "neighbor-role: customer") {
		t.Errorf("Deprecations[1] = %q", d[1])
	}
	if len(loadYAML(t, "validation:\n  rov: true\n").Deprecations()) != 0 {
		t.Error("Deprecations on a config without aspa-peers, want none")
	}
}
