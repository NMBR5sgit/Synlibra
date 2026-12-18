package resources

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
)

func loadSchema(t *testing.T, name string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "schemas", "resource", "1.0.0", name))
	if err != nil {
		t.Fatal(err)
	}
	v, err := canonjson.Decode(b, 0)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v.(map[string]any)
}

func sorted(a []string) []string {
	out := append([]string{}, a...)
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

func schemaKeys(t *testing.T, where string, s map[string]any) (required, props []string) {
	t.Helper()
	if s["additionalProperties"] != false {
		t.Errorf("%s: objects must be closed (additionalProperties false)", where)
	}
	for _, r := range s["required"].([]any) {
		required = append(required, r.(string))
	}
	for k := range s["properties"].(map[string]any) {
		props = append(props, k)
	}
	return sorted(required), sorted(props)
}

// TestShapesMatchSchemas keeps the validator's object shapes equal to the
// checked-in schemas in both directions.
func TestShapesMatchSchemas(t *testing.T) {
	res := loadSchema(t, "resource.schema.json")
	pay := loadSchema(t, "payloads.schema.json")
	ret := loadSchema(t, "retrieval.schema.json")
	envelope := map[string]bool{"resource": true, "publisher": true, "license": true, "compatibility": true, "dependency": true, "attachment": true}
	for name, sh := range Shapes {
		var s map[string]any
		switch {
		case name == "envelope":
			s = res
		case envelope[name]:
			s, _ = res["$defs"].(map[string]any)[name].(map[string]any)
		case name == "retrieval":
			s, _ = ret["$defs"].(map[string]any)[name].(map[string]any)
		default:
			s, _ = pay["$defs"].(map[string]any)[name].(map[string]any)
		}
		if s == nil {
			t.Errorf("shape %s has no schema definition", name)
			continue
		}
		req, props := schemaKeys(t, name, s)
		if !reflect.DeepEqual(req, sorted(sh.Required)) {
			t.Errorf("%s: schema required %v != shape %v", name, req, sorted(sh.Required))
		}
		if want := sorted(append(append([]string{}, sh.Required...), sh.Optional...)); !reflect.DeepEqual(props, want) {
			t.Errorf("%s: schema properties %v != shape %v", name, props, want)
		}
	}
	// Every closed object definition in the payload schema is a shape, and
	// every registered type has a payload definition.
	for name, d := range pay["$defs"].(map[string]any) {
		// match documents are validated by internal/rules, not by a shape.
		if m := d.(map[string]any); m["additionalProperties"] == false && name != "match" {
			if _, ok := Shapes[name]; !ok {
				t.Errorf("payload schema object %s has no validator shape", name)
			}
		}
	}
	for _, typ := range Types() {
		if _, ok := pay["$defs"].(map[string]any)[typ]; !ok {
			t.Errorf("type %s has no payload schema", typ)
		}
	}
	// The envelope's string limits follow the normative schema.
	props := res["$defs"].(map[string]any)["resource"].(map[string]any)["properties"].(map[string]any)
	if props["name"].(map[string]any)["maxLength"] != json1("256") || props["version"].(map[string]any)["maxLength"] != json1("128") {
		t.Error("resource.schema.json name/version limits changed; update the validator")
	}
}

func json1(s string) json.Number { return json.Number(s) }
