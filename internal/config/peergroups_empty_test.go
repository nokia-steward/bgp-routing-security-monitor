package config

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// An empty list in a match must not widen the group to every peer.
func TestPeerGroupEmptyMatchList(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(strings.NewReader("peer-groups:\n  - name: vpn-no-rov\n    match:\n      vrfs: []\n    rov: false\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "vrfs is empty") {
		t.Errorf("Load = %v, want the empty vrfs list refused", err)
	}
}
