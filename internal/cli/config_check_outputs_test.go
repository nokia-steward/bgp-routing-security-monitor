package cli

import (
	"strings"
	"testing"
)

// An output that is accepted but not implemented yet is printed as a
// warning, and the check still passes (Antoine's config from #168).
func TestConfigCheckWarnsUnimplementedOutputs(t *testing.T) {
	out, path, err := runRaven(t, `outputs:
  kafka: {brokers: ["localhost:9092"], topic: raven}
`, "config", "check")
	if err != nil {
		t.Fatalf("config check = %v, want exit 0 with a warning:\n%s", err, out)
	}
	for _, want := range []string{
		path + ": warning: outputs.kafka is not implemented yet",
		path + ": OK, 1 warning",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
