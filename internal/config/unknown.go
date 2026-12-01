package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"
)

// UnknownKey is a key in a config file that no Config field reads.
type UnknownKey struct {
	// Path is the key's dotted path, with list indexes:
	// events.rules[0].trigger.prefixs. The last element is spelt as in
	// the file; the elements before it are the schema's names.
	Path string
	// Line and Column locate the key in the file, 1-based. Zero when the
	// config was not read from a YAML file.
	Line, Column int
}

// UnknownKeysError is a config that sets keys RAVEN does not read. A
// misspelt key would otherwise be dropped silently, and a must-fire event
// rule with a typo in it would never fire.
type UnknownKeysError struct {
	File string // the config file, "" if not known
	Keys []UnknownKey
}

func (e *UnknownKeysError) Error() string {
	var b strings.Builder
	noun := "keys"
	if len(e.Keys) == 1 {
		noun = "key"
	}
	if e.File != "" {
		fmt.Fprintf(&b, "%d unknown config %s in %s:", len(e.Keys), noun, e.File)
	} else {
		fmt.Fprintf(&b, "%d unknown config %s:", len(e.Keys), noun)
	}
	for _, k := range e.Keys {
		b.WriteString("\n  ")
		b.WriteString(k.Location(e.File))
	}
	return b.String()
}

// Location renders k as "file:line:column: path", the form editors and
// grep understand. Parts that are not known are left out.
func (k UnknownKey) Location(file string) string {
	var loc string
	switch {
	case file != "" && k.Line > 0:
		loc = fmt.Sprintf("%s:%d:%d: ", file, k.Line, k.Column)
	case k.Line > 0:
		loc = fmt.Sprintf("line %d:%d: ", k.Line, k.Column)
	}
	return loc + k.Path
}

// maxConfigDepth bounds the schema walk. Config nests a few levels deep
// (compound triggers recurse); this only guards against pathological input.
const maxConfigDepth = 64

// UnknownKeysYAML returns every key in the YAML document data that is not
// in the Config schema, in file order. The schema is Config's mapstructure
// tags, so a field added to Config is a known key with no other change.
//
// A key is matched as viper matches it, ignoring case. The values of map
// fields (headers, resource_attributes) are free-form. Only the first
// document of a multi-document file is read, as viper does.
//
// A key that exists in the schema but means nothing for its context is not
// reported: TriggerConfig and ActionConfig hold the fields of every trigger
// and action type, so `postures` on a prefix trigger is a known key.
// TODO(PR4): per-type checking of trigger and action keys arrives with the
// new rule types and the must-fire default-route rules.
func UnknownKeysYAML(data []byte) ([]UnknownKey, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, nil // empty file: nothing set
	}
	var out []UnknownKey
	walkUnknown(doc.Content[0], reflect.TypeOf(Config{}), "", 0, &out)
	return out, nil
}

func walkUnknown(n *yaml.Node, t reflect.Type, path string, depth int, out *[]UnknownKey) {
	if depth > maxConfigDepth {
		return
	}
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		if n.Kind != yaml.MappingNode {
			return // a scalar or null where a section goes: a decode error, not a key
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.ShortTag() == "!!merge" {
				// A merge key brings in an anchored mapping (or a list
				// of them) at this level.
				walkUnknown(v, t, path, depth+1, out)
				continue
			}
			f, ok := fieldByKey(t, k.Value)
			if !ok {
				*out = append(*out, UnknownKey{Path: path + k.Value, Line: k.Line, Column: k.Column})
				continue
			}
			walkUnknown(v, f.Type, path+fieldKey(f)+".", depth+1, out)
		}
	case reflect.Slice, reflect.Array:
		if n.Kind != yaml.SequenceNode {
			return
		}
		base := strings.TrimSuffix(path, ".")
		for i, e := range n.Content {
			walkUnknown(e, t.Elem(), fmt.Sprintf("%s[%d].", base, i), depth+1, out)
		}
	case reflect.Map:
		if n.Kind != yaml.MappingNode {
			return
		}
		// Keys are free-form; values are checked against the element type.
		for i := 0; i+1 < len(n.Content); i += 2 {
			walkUnknown(n.Content[i+1], t.Elem(), path+n.Content[i].Value+".", depth+1, out)
		}
	}
}

// fieldKey is the config key of struct field f: its mapstructure tag, or
// the field name without one, as mapstructure decodes it.
func fieldKey(f reflect.StructField) string {
	name, _, _ := strings.Cut(f.Tag.Get("mapstructure"), ",")
	if name == "" {
		name = f.Name
	}
	return name
}

// fieldByKey finds the exported field of struct type t that config key key
// sets, ignoring case as viper does.
func fieldByKey(t reflect.Type, key string) (reflect.StructField, bool) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() || f.Tag.Get("mapstructure") == "-" {
			continue
		}
		if strings.EqualFold(fieldKey(f), key) {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

// unknownKeysInFile returns the unknown keys of the YAML config file viper
// read, and that file. It returns no keys when viper read no file, or a
// file that is not YAML: for those, decoding with ErrorUnused still
// rejects unknown keys, without line numbers.
func unknownKeysInFile() ([]UnknownKey, string, error) {
	file := viper.ConfigFileUsed()
	if file == "" {
		return nil, "", nil
	}
	switch strings.ToLower(filepath.Ext(file)) {
	case ".yaml", ".yml":
	default:
		return nil, file, nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, file, nil // viper found no file there either
		}
		return nil, file, fmt.Errorf("reading %s: %w", file, err)
	}
	keys, err := UnknownKeysYAML(data)
	if err != nil {
		return nil, file, fmt.Errorf("parsing %s: %w", file, err)
	}
	return keys, file, nil
}
