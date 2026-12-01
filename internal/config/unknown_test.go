package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// strictConfig has three unknown keys at different depths, one inside a
// list and one inside a compound trigger's sub-trigger list, plus known
// keys in mixed case and free-form map keys.
const strictConfig = `bmp:
  listen: ":11019"
  Allowed-Routers: ["10.0.0.0/8"]
validation:
  rvo: false
rtr:
  caches:
    - address: "127.0.0.1:3323"
      preferance: 1
outputs:
  otel:
    resource_attributes:
      anything_goes: x
    headers:
      X-Any: y
events:
  rules:
    - name: r
      trigger:
        type: compound
        triggers:
          - type: prefix
            prefixs: "0.0.0.0/0"
      actions:
        - type: webhook
          url: https://hooks.example.com/raven
          headers:
            X-Also-Free: z
`

func TestUnknownKeysYAMLListsEveryKeyWithPathAndLine(t *testing.T) {
	keys, err := UnknownKeysYAML([]byte(strictConfig))
	if err != nil {
		t.Fatal(err)
	}
	want := []UnknownKey{
		{Path: "validation.rvo", Line: 5, Column: 3},
		{Path: "rtr.caches[0].preferance", Line: 9, Column: 7},
		{Path: "events.rules[0].trigger.triggers[0].prefixs", Line: 23, Column: 13},
	}
	if !reflect.DeepEqual(keys, want) {
		t.Errorf("unknown keys:\n got %+v\nwant %+v", keys, want)
	}
}

// Every key of the shipped minimal config, and an anchor merged into a
// section, are known; a merged-in unknown key is reported where it is
// written.
func TestUnknownKeysYAMLKnownAndMerged(t *testing.T) {
	for name, doc := range map[string]string{
		"empty":    "",
		"comments": "# nothing set\n",
		"sections": "bmp:\n  tls:\n    tls-min-version: \"1.3\"\noutputs:\n  prometheus:\n    listen: \":9595\"\ndebug:\n  pprof:\n    listen: \"\"\n",
		"null":     "bmp:\nrtr:\n  caches:\n",
	} {
		keys, err := UnknownKeysYAML([]byte(doc))
		if err != nil || len(keys) != 0 {
			t.Errorf("%s: %v, %+v; want no unknown keys", name, err, keys)
		}
	}
	doc := "x-cache: &c\n  transport: tcp\n  bogus: 1\nrtr:\n  caches:\n    - <<: *c\n      address: a\n"
	keys, err := UnknownKeysYAML([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := []UnknownKey{{Path: "x-cache", Line: 1, Column: 1}, {Path: "rtr.caches[0].bogus", Line: 3, Column: 3}}
	if !reflect.DeepEqual(keys, want) {
		t.Errorf("merged: got %+v, want %+v", keys, want)
	}
}

// writeConfigFile points viper at a config file holding body, as raven
// serve's initConfig does.
func writeConfigFile(t *testing.T, body string) string {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	path := filepath.Join(t.TempDir(), "raven.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	viper.SetConfigFile(path)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatal(err)
	}
	return path
}

// raven serve's Load refuses a config with unknown keys and names all of
// them at once, with file and line, not just the first.
func TestLoadRejectsAllUnknownKeysAtOnce(t *testing.T) {
	path := writeConfigFile(t, strictConfig)
	_, err := Load()
	var uk *UnknownKeysError
	if !errors.As(err, &uk) {
		t.Fatalf("Load error = %v, want an *UnknownKeysError", err)
	}
	if uk.File != path || len(uk.Keys) != 3 {
		t.Errorf("error names %q and %d keys, want %q and 3", uk.File, len(uk.Keys), path)
	}
	msg := err.Error()
	for _, want := range []string{
		"3 unknown config keys in " + path,
		path + ":5:3: validation.rvo",
		path + ":9:7: rtr.caches[0].preferance",
		path + ":23:13: events.rules[0].trigger.triggers[0].prefixs",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q:\n%s", want, msg)
		}
	}
}

// A config not read from a YAML file (a reader, or another format) still
// cannot carry unknown keys: decoding with ErrorUnused rejects them.
func TestLoadRejectsUnknownKeysWithoutAFile(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(strings.NewReader("validation:\n  rvo: false\nbmp:\n  lisen: x\n")); err != nil {
		t.Fatal(err)
	}
	_, err := Load()
	if err == nil {
		t.Fatal("Load accepted unknown keys")
	}
	for _, want := range []string{"rvo", "lisen"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
}

// Check lists every unknown key and still runs the value checks; Load
// would stop at the keys.
func TestCheckReportsUnknownKeysAndValueErrors(t *testing.T) {
	path := writeConfigFile(t, strictConfig)
	r := Check()
	if r.File != path || len(r.Unknown) != 3 || r.Err != nil || r.OK() {
		t.Errorf("Check = %+v, want 3 unknown keys in %s and no value error", r, path)
	}

	writeConfigFile(t, "validation:\n  rvo: true\n  aspa-default-procedure: sideways\n")
	r = Check()
	if len(r.Unknown) != 1 || r.Err == nil || !strings.Contains(r.Err.Error(), "sideways") {
		t.Errorf("Check = %+v, want 1 unknown key and the aspa-default-procedure error", r)
	}

	writeConfigFile(t, "validation:\n  rov: true\n")
	if r := Check(); !r.OK() {
		t.Errorf("Check of a valid config = %+v, want OK", r)
	}
}

// The schema walk follows every Config field, so each key the config
// reference documents is known. This guards the walk against a field type
// it does not follow.
func TestEveryEnvKeyIsKnown(t *testing.T) {
	for _, key := range envKeys(reflect.TypeOf(Config{}), "") {
		parts := strings.Split(key, ".")
		var b strings.Builder
		for i, p := range parts {
			b.WriteString(strings.Repeat("  ", i) + p + ":")
			if i < len(parts)-1 {
				b.WriteString("\n")
			}
		}
		b.WriteString(" null\n")
		keys, err := UnknownKeysYAML([]byte(b.String()))
		if err != nil || len(keys) != 0 {
			t.Errorf("%s: %v %+v, want known", key, err, keys)
		}
	}
}
