package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"
)

// repoRoot is the repository root, from this package's directory.
const repoRoot = "../.."

// repoConfigs are the complete raven configs in the repository.
var repoConfigs = []string{"raven.yaml", "lab/loc-rib/raven.yaml"}

// Every complete config in the repository loads as raven serve loads it:
// strict keys, validated values, trigger keys checked per type.
func TestRepoConfigsLoad(t *testing.T) {
	for _, name := range repoConfigs {
		t.Run(name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			viper.SetConfigFile(filepath.Join(repoRoot, name))
			if err := viper.ReadInConfig(); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(); err != nil {
				t.Errorf("%s does not load: %v", name, err)
			}
		})
	}
}

var (
	mdYAMLBlock     = regexp.MustCompile("(?s)```ya?ml\n(.*?)```")
	shellYAMLString = regexp.MustCompile(`(?s)<< 'YAML'\n(.*?)\nYAML\n`)
)

// yamlSnippets returns the YAML examples in the repository that may hold
// event rules, by where they are: the yaml blocks of every Markdown file
// outside design/ and site/, the YAML heredocs of the lab scripts, and the
// complete configs.
func yamlSnippets(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(repoRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(repoRoot, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			switch rel {
			case ".git", "site", "design", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		var re *regexp.Regexp
		switch {
		case strings.HasSuffix(rel, ".md"):
			re = mdYAMLBlock
		case strings.HasPrefix(rel, "lab/") && strings.HasSuffix(rel, ".sh"):
			re = shellYAMLString
		default:
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, m := range re.FindAllStringSubmatch(string(b), -1) {
			out[fmt.Sprintf("%s (YAML example %d)", rel, i+1)] = m[1]
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range repoConfigs {
		b, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatal(err)
		}
		out[name] = string(b)
	}
	return out
}

// findTriggers calls f with the value of every "trigger" key in n.
func findTriggers(n any, f func(any)) {
	switch n := n.(type) {
	case map[string]any:
		for k, v := range n {
			if k == "trigger" {
				f(v)
			}
			findTriggers(v, f)
		}
	case []any:
		for _, v := range n {
			findTriggers(v, f)
		}
	}
}

// Every event rule trigger in the repository's examples, documentation
// and lab scripts included, uses only keys its trigger type reads, and no
// unknown key: none of them stops startup.
func TestRepoExampleTriggers(t *testing.T) {
	found := 0
	for where, text := range yamlSnippets(t) {
		if !strings.Contains(text, "trigger:") {
			continue
		}
		var doc any
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			t.Errorf("%s: a YAML example with an event rule does not parse: %v", where, err)
			continue
		}
		findTriggers(doc, func(v any) {
			found++
			var tc TriggerConfig
			dec, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{Result: &tc, ErrorUnused: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := dec.Decode(v); err != nil {
				t.Errorf("%s: trigger %v: %v", where, v, err)
				return
			}
			if err := CheckTriggerKeys(tc); err != nil {
				t.Errorf("%s: trigger %v: %v", where, v, err)
			}
		})
	}
	t.Logf("checked %d triggers", found)
	// There are 26 at the time of writing: the walk must not come back
	// (nearly) empty because a path or pattern broke.
	if found < 20 {
		t.Errorf("found %d triggers in the repository's examples, want at least 20", found)
	}
}
