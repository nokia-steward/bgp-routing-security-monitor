package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestVRFsFromYAML(t *testing.T) {
	cfg := loadYAML(t, `
vrfs:
  - name: internet-mobile
    rds: ["65000:100", "65000:1*"]
    routers: ["upe-*", "10.0.0.0/24"]
  - name: internet-residential
    rds: ["65000:200"]
`)
	if len(cfg.VRFs) != 2 || cfg.VRFs[0].Name != "internet-mobile" || len(cfg.VRFs[0].RDs) != 2 ||
		len(cfg.VRFs[0].Routers) != 2 || cfg.VRFs[1].Routers != nil {
		t.Errorf("vrfs = %+v", cfg.VRFs)
	}
}

func TestVRFsValidation(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, want string
	}{
		{"global reserved", "vrfs:\n  - name: global\n    rds: [\"65000:1\"]\n", "reserved"},
		{"unnamed reserved", "vrfs:\n  - name: unnamed\n    rds: [\"65000:1\"]\n", "reserved"},
		{"colon in name", "vrfs:\n  - name: \"a:b\"\n    rds: [\"65000:1\"]\n", "invalid VRF name"},
		{"empty name", "vrfs:\n  - rds: [\"65000:1\"]\n", "invalid VRF name"},
		{"duplicate", "vrfs:\n  - name: a\n    rds: [\"65000:1\"]\n  - name: a\n    rds: [\"65000:2\"]\n", "duplicate"},
		{"no rds", "vrfs:\n  - name: a\n", "at least one RD"},
		{"bad rd", "vrfs:\n  - name: a\n    rds: [\"65000\"]\n", "rds:"},
		{"zero rd", "vrfs:\n  - name: a\n    rds: [\"0:0\"]\n", "global instance"},
		{"wildcard in admin", "vrfs:\n  - name: a\n    rds: [\"6500*:1\"]\n", "only after the colon"},
		{"bad router", "vrfs:\n  - name: a\n    rds: [\"65000:1\"]\n    routers: [\"10.0.0.0/33\"]\n", "routers:"},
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

// A misspelt key inside a vrfs entry is refused, as anywhere else. (Read
// from a reader, not a file, the strict decode names it.)
func TestVRFsUnknownKey(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(strings.NewReader("vrfs:\n  - name: a\n    rd: [\"65000:1\"]\n")); err != nil {
		t.Fatal(err)
	}
	_, err := Load()
	var uk *UnknownKeysError
	switch {
	case errors.As(err, &uk):
		if len(uk.Keys) != 1 || uk.Keys[0].Path != "vrfs[0].rd" {
			t.Errorf("unknown keys %v, want vrfs[0].rd", uk.Keys)
		}
	case err == nil || !strings.Contains(err.Error(), "vrfs[0]") || !strings.Contains(err.Error(), "rd"):
		t.Errorf("Load = %v, want vrfs[0].rd refused", err)
	}
}
