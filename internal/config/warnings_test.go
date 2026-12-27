package config

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// A config that sets an output RAVEN does not implement yet loads, with a
// warning for each such output; one that sets none gets no warning.
func TestWarningsForUnimplementedOutputs(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
		want []string
	}{
		{"none", "outputs:\n  prometheus:\n    listen: \":9595\"\n", nil},
		{"kafka", "outputs:\n  kafka:\n    brokers: [\"localhost:9092\"]\n    topic: raven\n", []string{"outputs.kafka"}},
		{"file", "outputs:\n  file:\n    path: /tmp/raven.ndjson\n", []string{"outputs.file"}},
		{"bmp kafka", "bmp:\n  kafka:\n    brokers: [\"localhost:9092\"]\n", []string{"bmp.kafka"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			viper.SetConfigType("yaml")
			if err := viper.ReadConfig(strings.NewReader(tc.yaml)); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			got := Warnings(cfg)
			if len(got) != len(tc.want) {
				t.Fatalf("warnings %q, want %d", got, len(tc.want))
			}
			for i, w := range tc.want {
				if !strings.HasPrefix(got[i], w+" is not implemented yet") {
					t.Errorf("warning %q, want one for %s", got[i], w)
				}
			}
		})
	}
}
