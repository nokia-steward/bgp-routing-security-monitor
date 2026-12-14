package types

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// declaredPostures parses the package's source and returns the value of
// every constant declared with type SecurityPosture, so a posture added
// without a place in Postures is caught.
func declaredPostures(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	out := map[string]string{} // value -> constant name
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range af.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "SecurityPosture" {
					continue
				}
				for i, name := range vs.Names {
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Fatalf("%s: not a string literal", name.Name)
					}
					v, _ := strconv.Unquote(lit.Value)
					out[v] = name.Name
				}
			}
		}
	}
	return out
}

// Every SecurityPosture constant is in Postures, once, and nothing else is.
func TestPostureListComplete(t *testing.T) {
	declared := declaredPostures(t)
	if len(declared) == 0 {
		t.Fatal("no SecurityPosture constants found")
	}
	for v, name := range declared {
		if !IsPosture(SecurityPosture(v)) {
			t.Errorf("%s (%q) is missing from Postures", name, v)
		}
	}
	seen := map[SecurityPosture]bool{}
	for _, p := range Postures() {
		if seen[p] {
			t.Errorf("%q is in Postures twice", p)
		}
		seen[p] = true
		if _, ok := declared[string(p)]; !ok {
			t.Errorf("%q in Postures is not a declared SecurityPosture constant", p)
		}
	}
}

// The order is best to worst, as documented; the rank is the index.
func TestPostureOrder(t *testing.T) {
	want := []string{"secured", "origin-only", "path-only", "unverified", "not-evaluated", "pending", "path-suspect", "origin-invalid"}
	if got := PostureStrings(); !slices.Equal(got, want) {
		t.Errorf("PostureStrings() = %v, want %v", got, want)
	}
	for i, p := range Postures() {
		if PostureRank(p) != i {
			t.Errorf("PostureRank(%q) = %d, want %d", p, PostureRank(p), i)
		}
	}
	if PostureRank("") != -1 || PostureRank("valid") != -1 {
		t.Error("PostureRank of a non-posture is not -1")
	}
	// Postures returns a copy.
	Postures()[0] = "changed"
	if Postures()[0] != PostureSecured {
		t.Error("Postures() shares its backing array")
	}
}

func TestPostureOf(t *testing.T) {
	if got := PostureOf(&Route{}); got != PosturePending {
		t.Errorf("unvalidated route: %q, want pending", got)
	}
	if got := PostureOf(&Route{SecurityPosture: PostureNotEvaluated}); got != PostureNotEvaluated {
		t.Errorf("not-evaluated route: %q", got)
	}
	// DerivePosture never gives pending: it is only for routes not validated.
	for _, r := range []ROVState{ROVNotEvaluated, ROVValid, ROVInvalid, ROVNotFound} {
		for _, a := range []ASPAState{ASPANotEvaluated, ASPAValid, ASPAInvalid, ASPAUnknown, ASPAUnverifiable} {
			if p := ComputePosture(r, a); p == PosturePending || !IsPosture(p) {
				t.Errorf("%s/%s: %q", r, a, p)
			}
		}
	}
}

// The posture values in schema/rtr-impact.v1.json's from and to enums are
// Postures, in order. The enums list the ROV and ASPA states first.
func TestImpactSchemaPostures(t *testing.T) {
	b, err := os.ReadFile("../../schema/rtr-impact.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema any
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatal(err)
	}
	states := map[string]bool{"not_evaluated": true, "valid": true, "invalid": true,
		"not_found": true, "unknown": true, "unverifiable": true}
	found := 0
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, c := range v {
				if (k == "from" || k == "to") && c != nil {
					if m, ok := c.(map[string]any); ok {
						if e, ok := m["enum"].([]any); ok {
							found++
							var got []string
							for _, x := range e {
								if s := x.(string); !states[s] {
									got = append(got, s)
								}
							}
							if !reflect.DeepEqual(got, PostureStrings()) {
								t.Errorf("%s enum postures %v, want %v", k, got, PostureStrings())
							}
						}
					}
				}
				walk(c)
			}
		case []any:
			for _, c := range v {
				walk(c)
			}
		}
	}
	walk(schema)
	if found != 2 {
		t.Errorf("found %d from/to enums, want 2", found)
	}
}
