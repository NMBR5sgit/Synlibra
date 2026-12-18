package resources

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"unicode/utf8"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
)

// Configuration payloads validate their values against a declared schema
// (RPS §7.10). Core supports a constrained JSON Schema subset; any keyword
// outside it is rejected so a schema can never appear to constrain values it
// does not (R-15). No $ref, no pattern, no remote lookups.
var schemaKeywords = map[string]bool{
	"type": true, "properties": true, "required": true, "additionalProperties": true, "items": true,
	"enum": true, "const": true, "minimum": true, "maximum": true, "exclusiveMinimum": true, "exclusiveMaximum": true,
	"minLength": true, "maxLength": true, "minItems": true, "maxItems": true, "uniqueItems": true,
	"title": true, "description": true, "default": true,
}

var schemaTypes = map[string]bool{"object": true, "array": true, "string": true, "integer": true, "number": true, "boolean": true, "null": true}

const maxSchemaDepth = 16

func checkSchema(s map[string]any, p string, depth int) error {
	if depth > maxSchemaDepth {
		return bad(p, "schema nesting exceeds %d levels", maxSchemaDepth)
	}
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		kp := p + "." + k
		if !schemaKeywords[k] {
			return bad(kp, "unsupported schema keyword")
		}
		v := s[k]
		switch k {
		case "type":
			if _, err := typeList(v, kp); err != nil {
				return err
			}
		case "properties":
			props, ok := v.(map[string]any)
			if !ok {
				return bad(kp, "must be an object")
			}
			names := make([]string, 0, len(props))
			for n := range props {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				sub, ok := props[n].(map[string]any)
				if !ok {
					return bad(kp+"."+n, "must be a schema object")
				}
				if err := checkSchema(sub, kp+"."+n, depth+1); err != nil {
					return err
				}
			}
		case "items":
			sub, ok := v.(map[string]any)
			if !ok {
				return bad(kp, "must be a schema object")
			}
			if err := checkSchema(sub, kp, depth+1); err != nil {
				return err
			}
		case "required":
			if _, err := stringList(v, kp, listOpt{maxItems: 256, unique: true, item: textOpt{min: 1, max: 256}}); err != nil {
				return err
			}
		case "additionalProperties", "uniqueItems":
			if _, ok := v.(bool); !ok {
				return bad(kp, "must be a boolean")
			}
		case "enum":
			if a, ok := v.([]any); !ok || len(a) == 0 || len(a) > 256 {
				return bad(kp, "must be an array of 1 to 256 values")
			}
		case "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum":
			if _, ok := v.(json.Number); !ok {
				return bad(kp, "must be a number")
			}
		case "minLength", "maxLength", "minItems", "maxItems":
			if _, err := integer(v, kp, 0, 1<<31); err != nil {
				return err
			}
		case "title", "description":
			if _, ok := v.(string); !ok {
				return bad(kp, "must be a string")
			}
		}
	}
	return nil
}

func typeList(v any, p string) ([]string, error) {
	var ts []string
	switch t := v.(type) {
	case string:
		ts = []string{t}
	case []any:
		var err error
		if ts, err = stringList(t, p, listOpt{maxItems: 7, unique: true, item: textOpt{min: 1, max: 16}}); err != nil {
			return nil, err
		}
	default:
		return nil, bad(p, "must be a type name or an array of type names")
	}
	if len(ts) == 0 {
		return nil, bad(p, "must name at least one type")
	}
	for _, x := range ts {
		if !schemaTypes[x] {
			return nil, bad(p, "unknown type %q", x)
		}
	}
	return ts, nil
}

func jsonType(v any) []string {
	switch t := v.(type) {
	case nil:
		return []string{"null"}
	case bool:
		return []string{"boolean"}
	case string:
		return []string{"string"}
	case map[string]any:
		return []string{"object"}
	case []any:
		return []string{"array"}
	case json.Number:
		if _, err := integer(t, "", -(1 << 62), 1<<62); err == nil {
			return []string{"integer", "number"}
		}
		return []string{"number"}
	}
	return nil
}

func canonical(v any) string {
	b, _ := canonjson.Marshal(v)
	return string(b)
}

func num(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(string(n), 64)
	return f, err == nil
}

// validateValue validates v against a schema accepted by checkSchema.
func validateValue(s map[string]any, v any, p string) error {
	if t, ok := s["type"]; ok {
		want, _ := typeList(t, p)
		match := false
		for _, have := range jsonType(v) {
			for _, w := range want {
				match = match || have == w
			}
		}
		if !match {
			return bad(p, "does not match the declared type")
		}
	}
	if e, ok := s["enum"].([]any); ok {
		found := false
		for _, x := range e {
			found = found || canonical(x) == canonical(v)
		}
		if !found {
			return bad(p, "is not one of the allowed values")
		}
	}
	if c, ok := s["const"]; ok && canonical(c) != canonical(v) {
		return bad(p, "does not equal the declared constant")
	}
	if f, ok := num(v); ok {
		lim := func(k string, okf func(f, l float64) bool) error {
			if l, ok := num(s[k]); ok && !okf(f, l) {
				return bad(p, "violates %s", k)
			}
			return nil
		}
		for k, fn := range map[string]func(f, l float64) bool{
			"minimum": func(f, l float64) bool { return f >= l }, "maximum": func(f, l float64) bool { return f <= l },
			"exclusiveMinimum": func(f, l float64) bool { return f > l }, "exclusiveMaximum": func(f, l float64) bool { return f < l },
		} {
			if err := lim(k, fn); err != nil {
				return err
			}
		}
	}
	bound := func(k string, n int, min bool) error {
		if l, ok := s[k]; ok {
			li, _ := integer(l, "", 0, 1<<31)
			if (min && int64(n) < li) || (!min && int64(n) > li) {
				return bad(p, "violates %s", k)
			}
		}
		return nil
	}
	switch t := v.(type) {
	case string:
		n := utf8.RuneCountInString(t)
		if err := bound("minLength", n, true); err != nil {
			return err
		}
		if err := bound("maxLength", n, false); err != nil {
			return err
		}
	case []any:
		if err := bound("minItems", len(t), true); err != nil {
			return err
		}
		if err := bound("maxItems", len(t), false); err != nil {
			return err
		}
		if u, _ := s["uniqueItems"].(bool); u {
			seen := map[string]bool{}
			for i, x := range t {
				c := canonical(x)
				if seen[c] {
					return bad(fmt.Sprintf("%s[%d]", p, i), "duplicate item")
				}
				seen[c] = true
			}
		}
		if items, ok := s["items"].(map[string]any); ok {
			for i, x := range t {
				if err := validateValue(items, x, fmt.Sprintf("%s[%d]", p, i)); err != nil {
					return err
				}
			}
		}
	case map[string]any:
		if req, ok := s["required"].([]any); ok {
			for _, r := range req {
				if _, ok := t[r.(string)]; !ok {
					return bad(p+"."+r.(string), "is required")
				}
			}
		}
		props, _ := s["properties"].(map[string]any)
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if sub, ok := props[k].(map[string]any); ok {
				if err := validateValue(sub, t[k], p+"."+k); err != nil {
					return err
				}
			} else if ap, ok := s["additionalProperties"].(bool); ok && !ap {
				return bad(p+"."+k, "is not declared by the schema")
			}
		}
	}
	return nil
}
