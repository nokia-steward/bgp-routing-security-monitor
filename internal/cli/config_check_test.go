package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
)

// staleConfig has two unknown keys: a misspelt one and one from an older
// release, the cases a stricter raven serve now stops on.
const staleConfig = `bmp:
  listen: ":11019"
validation:
  rov: true
  aspa-procedure: upstream
events:
  rules:
    - name: invalid-origin
      trigger:
        type: posture
        postures: [origin-invalid]
        cooldwn: 60s
      actions:
        - type: log
`

// runRaven runs raven with args against a config file holding body, and
// returns what it printed and its error (main exits 1 on a non-nil one).
func runRaven(t *testing.T, body string, args ...string) (string, string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "raven.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := cfgFile
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	t.Cleanup(func() {
		cfgFile = prev
		configReadErr = nil
		rootCmd.SetOut(nil)
		rootCmd.SetArgs(nil)
	})
	rootCmd.SetArgs(append(args, "--config", path))
	err := rootCmd.Execute()
	return out.String(), path, err
}

// raven config check prints every unknown key with its path and line, and
// fails, without starting anything.
func TestConfigCheckListsUnknownKeys(t *testing.T) {
	out, path, err := runRaven(t, staleConfig, "config", "check")
	if err == nil {
		t.Fatalf("config check passed a config with unknown keys:\n%s", out)
	}
	for _, want := range []string{
		path + ":5:3: validation.aspa-procedure: unknown key",
		path + ":12:9: events.rules[0].trigger.cooldwn: unknown key",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(err.Error(), "2 unknown keys") {
		t.Errorf("error = %v, want it to count 2 unknown keys", err)
	}
}

// Value errors are reported too, after the unknown keys.
func TestConfigCheckReportsValueErrors(t *testing.T) {
	out, _, err := runRaven(t, "validation:\n  aspa-default-procedure: sideways\n  rvo: true\n", "config", "check")
	if err == nil || !strings.Contains(err.Error(), "1 unknown key and an invalid value") {
		t.Errorf("error = %v, want 1 unknown key and an invalid value", err)
	}
	if !strings.Contains(out, "validation.rvo: unknown key") || !strings.Contains(out, "sideways") {
		t.Errorf("output lacks the unknown key or the value error:\n%s", out)
	}
}

func TestConfigCheckAcceptsValidConfig(t *testing.T) {
	out, path, err := runRaven(t, validConfig, "config", "check")
	if err != nil {
		t.Fatalf("config check = %v for a valid config:\n%s", err, out)
	}
	if strings.TrimSpace(out) != path+": OK" {
		t.Errorf("output = %q, want %q", out, path+": OK")
	}
}

// With no config file to check, config check fails: raven serve would run
// on defaults, which is rarely what was meant.
func TestConfigCheckWithoutConfigFile(t *testing.T) {
	prev := cfgFile
	t.Cleanup(func() { cfgFile = prev; configReadErr = nil })
	cfgFile = ""
	initConfig() // no raven.yaml in the package directory
	if err := runConfigCheck(&bytes.Buffer{}); !errors.Is(err, errNoConfigFile) {
		t.Errorf("config check = %v, want errNoConfigFile", err)
	}
}

// raven serve stops at startup on unknown keys and names all of them at
// once, before binding any port.
func TestServeRejectsAllUnknownKeys(t *testing.T) {
	_, path, err := runRaven(t, staleConfig, "serve")
	var uk *config.UnknownKeysError
	if !errors.As(err, &uk) {
		t.Fatalf("serve = %v, want an unknown-keys error", err)
	}
	for _, want := range []string{
		"2 unknown config keys in " + path,
		path + ":5:3: validation.aspa-procedure",
		path + ":12:9: events.rules[0].trigger.cooldwn",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}
