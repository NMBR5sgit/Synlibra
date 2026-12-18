package rules

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Matching language identity (R-15). The language version is independent of
// any resource version (MATCH §5.8).
const (
	MatchLanguage = "synlibra.match"
	MatchVersion  = "1.0.0"
)

// Static limits enforced before evaluation (MATCH §5.3, §18).
const (
	MaxDepth          = 16
	MaxNodes          = 256
	MaxChildren       = 64
	MaxListValues     = 256
	MaxValueLength    = 1024
	maxFieldNameBytes = 64
)

// FieldType is a registered context field's data type.
type FieldType string

// Field types. Text fields compare after NFC (and case fold when
// CaseInsensitive); identifiers compare exactly (MATCH §5.6).
const (
	TypeText           FieldType = "text"
	TypeIdentifier     FieldType = "identifier"
	TypeTextList       FieldType = "text_list"
	TypeIdentifierList FieldType = "identifier_list"
)

// Source classifications (MATCH §4.3).
const (
	SourceCoreVerified  = "core_verified"
	SourceOrgVerified   = "organization_verified"
	SourceAgentSupplied = "registered_agent_supplied"
	SourceTaskMetadata  = "user_task_metadata"
)

// Field is a registered matching field (MATCH §5.5).
type Field struct {
	Name            string    `json:"field"`
	Type            FieldType `json:"type"`
	CaseInsensitive bool      `json:"case_insensitive"`
	Source          string    `json:"source"`
	MayBeAbsent     bool      `json:"may_be_absent"`
	MandatoryUse    bool      `json:"usable_in_mandatory_rules"`
	Since           string    `json:"since"`
}

// Operators (MATCH §5.3-5.4).
const (
	OpAlways  = "always"
	OpAll     = "all"
	OpAny     = "any"
	OpNot     = "not"
	OpEquals  = "equals"
	OpNotEq   = "not_equals"
	OpContain = "contains"
	OpAnyOf   = "contains_any"
	OpAllOf   = "contains_all"
	OpIn      = "in"
	OpExists  = "exists"
	OpPrefix  = "starts_with"
	OpSuffix  = "ends_with"
	OpGreater = "greater_than"
	OpLess    = "less_than"
	OpVersion = "version_satisfies"
)

// LogicalOperators and FieldOperators are the complete operator sets.
var (
	LogicalOperators = []string{OpAll, OpAlways, OpAny, OpNot}
	FieldOperators   = []string{OpAllOf, OpAnyOf, OpContain, OpEquals, OpExists, OpPrefix, OpSuffix, OpGreater, OpIn, OpLess, OpNotEq, OpVersion}
)

// operatorsFor lists the operators compatible with each field type. Numeric
// and version operators are defined by the language but no 1.0.0 field has a
// numeric or version type, so they are rejected as incompatible (MATCH §5.4:
// "The validator must reject incompatible combinations").
var operatorsFor = map[FieldType][]string{
	TypeText:           {OpEquals, OpNotEq, OpContain, OpIn, OpExists, OpPrefix, OpSuffix},
	TypeIdentifier:     {OpEquals, OpNotEq, OpIn, OpExists},
	TypeTextList:       {OpContain, OpAnyOf, OpAllOf, OpExists},
	TypeIdentifierList: {OpContain, OpAnyOf, OpAllOf, OpExists},
}

var fields = map[string]Field{}

func init() {
	add := func(name string, t FieldType, ci bool, src string) {
		fields[name] = Field{Name: name, Type: t, CaseInsensitive: ci, Source: src, MayBeAbsent: true, MandatoryUse: true, Since: MatchVersion}
	}
	// MATCH §4.2 initial context model.
	add("request_type", TypeText, true, SourceAgentSupplied)
	add("task_categories", TypeTextList, true, SourceTaskMetadata)
	add("task_tags", TypeTextList, true, SourceTaskMetadata)
	add("project_id", TypeIdentifier, false, SourceAgentSupplied)
	add("project_tags", TypeTextList, true, SourceAgentSupplied)
	add("agent_application", TypeIdentifier, false, SourceCoreVerified)
	add("agent_capabilities", TypeIdentifierList, false, SourceCoreVerified)
	add("machine_id", TypeIdentifier, false, SourceCoreVerified)
	add("principal_id", TypeIdentifier, false, SourceCoreVerified)
	add("team_ids", TypeIdentifierList, false, SourceOrgVerified)
	add("organization_id", TypeIdentifier, false, SourceOrgVerified)
	add("language", TypeText, true, SourceAgentSupplied)
	add("frameworks", TypeTextList, true, SourceAgentSupplied)
	add("file_types", TypeTextList, true, SourceAgentSupplied)
	add("environment_tags", TypeTextList, true, SourceAgentSupplied)
	add("explicit_resource_ids", TypeIdentifierList, false, SourceAgentSupplied)
	add("exclusions", TypeIdentifierList, false, SourceAgentSupplied)
}

// LookupField returns the registered field or false.
func LookupField(name string) (Field, bool) { f, ok := fields[name]; return f, ok }

// Fields returns the field registry sorted by name.
func Fields() []Field {
	out := make([]Field, 0, len(fields))
	for _, f := range fields {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Error is a static validation failure at a JSON path.
type Error struct {
	Path   string
	Reason string
}

func (e *Error) Error() string { return e.Path + ": " + e.Reason }

func fail(path, format string, a ...any) *Error {
	return &Error{Path: path, Reason: fmt.Sprintf(format, a...)}
}

// ValidateMatch statically validates a matching document decoded by the
// strict JSON decoder (map[string]any / []any / json.Number). Nothing is
// evaluated. Unknown fields, operators, keys and incompatible combinations
// fail (MATCH §5.4, §5.7).
func ValidateMatch(doc any, path string) error {
	m, ok := doc.(map[string]any)
	if !ok {
		return fail(path, "must be an object")
	}
	if err := exactKeys(m, path, "language", "version", "expression"); err != nil {
		return err
	}
	if m["language"] != MatchLanguage {
		return fail(path+".language", "must be %q", MatchLanguage)
	}
	if m["version"] != MatchVersion {
		return fail(path+".version", "unsupported matching language version (supported: %s)", MatchVersion)
	}
	nodes := 0
	return validateNode(m["expression"], path+".expression", 1, &nodes)
}

// IsUnconditional reports whether a valid matching document's expression is
// the "always" operator.
func IsUnconditional(doc any) bool {
	m, _ := doc.(map[string]any)
	e, _ := m["expression"].(map[string]any)
	return e != nil && e["operator"] == OpAlways
}

func exactKeys(m map[string]any, path string, keys ...string) error {
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
		if _, ok := m[k]; !ok {
			return fail(path+"."+k, "is required")
		}
	}
	extra := []string{}
	for k := range m {
		if !want[k] {
			extra = append(extra, k)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		return fail(path+"."+extra[0], "unknown property")
	}
	return nil
}

func validateNode(n any, path string, depth int, nodes *int) error {
	if depth > MaxDepth {
		return fail(path, "expression nesting exceeds %d levels", MaxDepth)
	}
	*nodes++
	if *nodes > MaxNodes {
		return fail(path, "expression exceeds %d nodes", MaxNodes)
	}
	m, ok := n.(map[string]any)
	if !ok {
		return fail(path, "must be an object")
	}
	op, ok := m["operator"].(string)
	if !ok {
		return fail(path+".operator", "is required and must be a string")
	}
	switch op {
	case OpAlways:
		return exactKeys(m, path, "operator")
	case OpAll, OpAny:
		if err := exactKeys(m, path, "operator", "conditions"); err != nil {
			return err
		}
		cs, ok := m["conditions"].([]any)
		if !ok || len(cs) == 0 || len(cs) > MaxChildren {
			return fail(path+".conditions", "must be an array of 1 to %d conditions", MaxChildren)
		}
		for i, c := range cs {
			if err := validateNode(c, fmt.Sprintf("%s.conditions[%d]", path, i), depth+1, nodes); err != nil {
				return err
			}
		}
		return nil
	case OpNot:
		if err := exactKeys(m, path, "operator", "condition"); err != nil {
			return err
		}
		return validateNode(m["condition"], path+".condition", depth+1, nodes)
	}
	return validateCondition(m, op, path)
}

func validateCondition(m map[string]any, op, path string) error {
	known := false
	for _, o := range FieldOperators {
		known = known || o == op
	}
	if !known {
		return fail(path+".operator", "unknown operator %q", op)
	}
	if err := exactKeys(m, path, "field", "operator", "value"); err != nil {
		return err
	}
	name, _ := m["field"].(string)
	f, ok := fields[name]
	if !ok || len(name) > maxFieldNameBytes {
		return fail(path+".field", "unknown field")
	}
	compatible := false
	for _, o := range operatorsFor[f.Type] {
		compatible = compatible || o == op
	}
	if !compatible {
		return fail(path+".operator", "operator %q is not compatible with %s field %q", op, f.Type, name)
	}
	vp := path + ".value"
	v := m["value"]
	switch op {
	case OpExists:
		if _, ok := v.(bool); !ok {
			return fail(vp, "must be a boolean")
		}
	case OpIn, OpAnyOf, OpAllOf:
		return stringList(v, vp)
	default: // equals, not_equals, contains, starts_with, ends_with
		s, ok := v.(string)
		if !ok {
			if _, isNum := v.(json.Number); isNum {
				return fail(vp, "must be a string for %s field %q", f.Type, name)
			}
			return fail(vp, "must be a string")
		}
		return valueString(s, vp, op != OpEquals && op != OpNotEq)
	}
	return nil
}

func stringList(v any, path string) error {
	a, ok := v.([]any)
	if !ok || len(a) == 0 || len(a) > MaxListValues {
		return fail(path, "must be an array of 1 to %d strings", MaxListValues)
	}
	seen := map[string]bool{}
	for i, x := range a {
		s, ok := x.(string)
		if !ok {
			return fail(fmt.Sprintf("%s[%d]", path, i), "must be a string")
		}
		if err := valueString(s, fmt.Sprintf("%s[%d]", path, i), true); err != nil {
			return err
		}
		if seen[NFC(s)] {
			return fail(fmt.Sprintf("%s[%d]", path, i), "duplicate value")
		}
		seen[NFC(s)] = true
	}
	return nil
}

func valueString(s, path string, nonEmpty bool) error {
	if nonEmpty && s == "" {
		return fail(path, "must not be empty")
	}
	if utf8.RuneCountInString(s) > MaxValueLength {
		return fail(path, "exceeds %d characters", MaxValueLength)
	}
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return fail(path, "must not contain control characters")
	}
	return nil
}
