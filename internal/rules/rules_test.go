package rules

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
)

func decode(t *testing.T, s string) any {
	t.Helper()
	v, err := canonjson.Decode([]byte(s), 0)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func doc(expr string) string {
	return `{"language":"synlibra.match","version":"1.0.0","expression":` + expr + `}`
}

func TestValidateMatchAccepts(t *testing.T) {
	for _, e := range []string{
		`{"operator":"always"}`,
		`{"field":"task_categories","operator":"contains","value":"software_development"}`,
		`{"operator":"all","conditions":[{"field":"frameworks","operator":"contains_any","value":["go","python"]},
			{"operator":"not","condition":{"field":"language","operator":"equals","value":"rust"}}]}`,
		`{"operator":"any","conditions":[{"field":"project_id","operator":"exists","value":true},
			{"field":"request_type","operator":"in","value":["code_review","file_operation"]},
			{"field":"request_type","operator":"starts_with","value":"code"}]}`,
		`{"field":"team_ids","operator":"contains_all","value":["019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20"]}`,
	} {
		if err := ValidateMatch(decode(t, doc(e)), "$.matching"); err != nil {
			t.Errorf("%s: %v", e, err)
		}
	}
	if !IsUnconditional(decode(t, doc(`{"operator":"always"}`))) {
		t.Fatal("always must be unconditional")
	}
}

func TestValidateMatchRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field":         doc(`{"field":"user_mood","operator":"equals","value":"x"}`),
		"unknown operator":      doc(`{"field":"language","operator":"matches_regex","value":".*"}`),
		"incompatible operator": doc(`{"field":"frameworks","operator":"starts_with","value":"g"}`),
		"numeric op no field":   doc(`{"field":"language","operator":"greater_than","value":3}`),
		"version op no field":   doc(`{"field":"language","operator":"version_satisfies","value":"^1.0.0"}`),
		"wrong value type":      doc(`{"field":"language","operator":"equals","value":1}`),
		"exists not bool":       doc(`{"field":"language","operator":"exists","value":"yes"}`),
		"empty in":              doc(`{"field":"language","operator":"in","value":[]}`),
		"duplicate in":          doc(`{"field":"language","operator":"in","value":["go","go"]}`),
		"empty all":             doc(`{"operator":"all","conditions":[]}`),
		"extra key":             doc(`{"operator":"always","script":"rm -rf /"}`),
		"missing value":         doc(`{"field":"language","operator":"equals"}`),
		"not array child":       doc(`{"operator":"not","condition":[]}`),
		"control char":          doc(`{"field":"language","operator":"equals","value":"a\u0000b"}`),
		"bad language":          `{"language":"jsonlogic","version":"1.0.0","expression":{"operator":"always"}}`,
		"bad version":           `{"language":"synlibra.match","version":"1.0","expression":{"operator":"always"}}`,
		"unknown top key":       `{"language":"synlibra.match","version":"1.0.0","expression":{"operator":"always"},"mode":"all"}`,
		"not object":            `[]`,
	}
	for name, d := range cases {
		err := ValidateMatch(decode(t, d), "$")
		var re *Error
		if !errors.As(err, &re) {
			t.Errorf("%s: want *Error, got %v", name, err)
		}
	}
}

func TestValidateMatchLimits(t *testing.T) {
	deep := `{"operator":"always"}`
	for i := 0; i < MaxDepth; i++ {
		deep = `{"operator":"not","condition":` + deep + `}`
	}
	err := ValidateMatch(decode(t, doc(deep)), "$")
	if err == nil || !strings.Contains(err.Error(), "nesting") {
		t.Fatalf("depth limit: %v", err)
	}
	leaf := `{"field":"language","operator":"exists","value":true}`
	group := `{"operator":"any","conditions":[` + strings.TrimSuffix(strings.Repeat(leaf+",", MaxChildren), ",") + `]}`
	many := `{"operator":"all","conditions":[` + strings.TrimSuffix(strings.Repeat(group+",", 5), ",") + `]}`
	err = ValidateMatch(decode(t, doc(many)), "$")
	if err == nil || !strings.Contains(err.Error(), "nodes") {
		t.Fatalf("node limit: %v", err)
	}
}

func TestFieldRegistry(t *testing.T) {
	fs := Fields()
	if len(fs) != 17 {
		t.Fatalf("MATCH §4.2 defines 17 fields, registry has %d", len(fs))
	}
	for _, f := range fs {
		if len(operatorsFor[f.Type]) == 0 || f.Source == "" || f.Since != MatchVersion {
			t.Errorf("field %s incomplete: %+v", f.Name, f)
		}
		if f.Type == TypeIdentifier || f.Type == TypeIdentifierList {
			if f.CaseInsensitive {
				t.Errorf("identifier field %s must compare exactly", f.Name)
			}
		}
	}
}

func TestTerms(t *testing.T) {
	got := Terms("The Deploy policies", "Release-boxes; RULES and rule", "ﬁle Ｃａｆé status")
	want := []string{"deploy", "policy", "release", "box", "rule", "file", "café", "status"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Terms = %v want %v", got, want)
	}
	if got := Terms("ÉCOLE", "école"); len(got) != 1 {
		t.Fatalf("case fold must merge: %v", got)
	}
	if Fold("Straße") != Fold("STRASSE") {
		t.Fatal("full case folding expected")
	}
	if NFC("é") != "é" {
		t.Fatal("NFC")
	}
}
