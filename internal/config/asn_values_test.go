package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// An AS number that does not fit is refused, not changed to another one,
// and private-origin-as: 0 is refused rather than ignored.
func TestASNValuesAreNotTruncated(t *testing.T) {
	for _, v := range []string{"1.34464", "4295031796", "-1"} {
		for name, yaml := range map[string]string{
			"private-origin-as": fmt.Sprintf("peer-groups:\n  - name: dia\n    private-origin-as: %s\n", v),
			"aspa-peers asn":    fmt.Sprintf("validation:\n  aspa-peers:\n    - asn: %s\n      neighbor-role: customer\n", v),
		} {
			t.Run(name+" "+v, func(t *testing.T) {
				viper.Reset()
				t.Cleanup(viper.Reset)
				viper.SetConfigType("yaml")
				if err := viper.ReadConfig(strings.NewReader(yaml)); err != nil {
					t.Fatal(err)
				}
				cfg, err := Load()
				if err == nil {
					t.Errorf("accepted: peer-groups %+v, aspa-peers %+v", cfg.PeerGroups, cfg.Validation.ASPAPeers)
				}
			})
		}
	}
}

func TestPrivateOriginASZeroRefused(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(strings.NewReader("peer-groups:\n  - name: dia\n    private-origin-as: 0\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "private-origin-as 0") {
		t.Errorf("Load = %v, want private-origin-as: 0 refused", err)
	}
}
