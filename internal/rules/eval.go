package rules

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Tri is a three-valued matching result (MATCH §6.1).
type Tri int8

// Three-valued results. The zero value is Unknown so that an unset result can
// never read as a match.
const (
	Unknown Tri = iota
	False
	True
)

func (t Tri) String() string {
	switch t {
	case True:
		return "true"
	case False:
		return "false"
	}
	return "unknown"
}

func triOf(b bool) Tri {
	if b {
		return True
	}
	return False
}

// Context limits (MATCH §4.4, §18). A context exceeding them is rejected.
const (
	MaxContextListItems  = 256  // per list field
	MaxContextTotalItems = 1024 // across all list fields
	MaxIdentifierLength  = 256
)

// Context is a validated evaluation context (MATCH §4). A field that is not
// present is unknown. A present field holds a normalized string, nil (known to
// have no value) or a normalized []string.
type Context struct {
	values  map[string]any
	sources map[string]string
}

// Value returns a field's value and whether it is known.
func (c *Context) Value(field string) (any, bool) {
	v, ok := c.values[field]
	return v, ok
}

// Source returns the provenance classification of a known field.
func (c *Context) Source(field string) string { return c.sources[field] }

// Known lists the known fields with their source, sorted by name. It holds
// classifications only, never values (MATCH §19.3).
func (c *Context) Known() []KnownField {
	out := make([]KnownField, 0, len(c.values))
	for f := range c.values {
		out = append(out, KnownField{Field: f, Source: c.sources[f]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Field < out[j].Field })
	return out
}

// KnownField is a known context field and its provenance.
type KnownField struct {
	Field  string `json:"field"`
	Source string `json:"source"`
}

// Strings returns a list field's values, or nil when unknown or null.
func (c *Context) Strings(field string) []string {
	v, _ := c.values[field].([]string)
	return v
}

// Verified holds the context values Core establishes itself from the
// authenticated session and verified installation state. Callers can never
// supply these (MATCH §4.3: an agent-supplied value is not verified identity).
type Verified struct {
	PrincipalID string
	MachineID   string
	// Agent is false for a direct human caller: agent_application is then
	// known to be null and agent_capabilities known to be empty.
	Agent             bool
	AgentApplication  string
	AgentCapabilities []string
	// OrganizationKnown is true when Core has verified organization state:
	// standalone (OrganizationID nil, no teams) or verified enrollment.
	// Otherwise organization_id and team_ids stay unknown.
	OrganizationKnown bool
	OrganizationID    *string
	TeamIDs           []string
}

// ContextError is a rejected context field.
type ContextError struct {
	Field  string
	Reason string
}

func (e *ContextError) Error() string { return "context." + e.Field + ": " + e.Reason }

// BuildContext validates caller-supplied context (decoded by the strict JSON
// decoder) and merges it with the verified values (MATCH §4, BuildEvaluationContext).
// Supplying a Core- or organization-verified field, an unknown field or a
// malformed value fails; nothing is guessed or coerced.
func BuildContext(input map[string]any, v Verified) (*Context, error) {
	c := &Context{values: map[string]any{}, sources: map[string]string{}}
	names := make([]string, 0, len(input))
	for k := range input {
		names = append(names, k)
	}
	sort.Strings(names)
	total := 0
	for _, name := range names {
		f, ok := fields[name]
		if !ok {
			return nil, &ContextError{name, "unknown context field"}
		}
		if f.Source == SourceCoreVerified || f.Source == SourceOrgVerified {
			return nil, &ContextError{name, "is established by Core and cannot be supplied"}
		}
		val, n, err := contextValue(f, input[name])
		if err != nil {
			return nil, &ContextError{name, err.Error()}
		}
		if total += n; total > MaxContextTotalItems {
			return nil, &ContextError{name, fmt.Sprintf("context lists exceed %d items in total", MaxContextTotalItems)}
		}
		c.values[name], c.sources[name] = val, f.Source
	}
	set := func(name string, val any, src string) { c.values[name], c.sources[name] = val, src }
	set("principal_id", v.PrincipalID, SourceCoreVerified)
	set("machine_id", v.MachineID, SourceCoreVerified)
	if v.Agent {
		set("agent_application", v.AgentApplication, SourceCoreVerified)
		set("agent_capabilities", normList(fields["agent_capabilities"], v.AgentCapabilities), SourceCoreVerified)
	} else {
		set("agent_application", nil, SourceCoreVerified)
		set("agent_capabilities", []string{}, SourceCoreVerified)
	}
	if v.OrganizationKnown {
		if v.OrganizationID == nil {
			set("organization_id", nil, SourceOrgVerified)
		} else {
			set("organization_id", *v.OrganizationID, SourceOrgVerified)
		}
		set("team_ids", normList(fields["team_ids"], v.TeamIDs), SourceOrgVerified)
	}
	return c, nil
}

// contextValue validates and normalizes one supplied value. It returns the
// number of list items for the total bound.
func contextValue(f Field, v any) (any, int, error) {
	switch f.Type {
	case TypeText, TypeIdentifier:
		if v == nil {
			return nil, 0, nil
		}
		s, ok := v.(string)
		if !ok {
			return nil, 0, fmt.Errorf("must be a string or null")
		}
		if err := contextString(f, s); err != nil {
			return nil, 0, err
		}
		return norm1(f, s), 0, nil
	default:
		a, ok := v.([]any)
		if !ok {
			return nil, 0, fmt.Errorf("must be an array of strings")
		}
		if len(a) > MaxContextListItems {
			return nil, 0, fmt.Errorf("exceeds %d items", MaxContextListItems)
		}
		ss := make([]string, len(a))
		for i, x := range a {
			s, ok := x.(string)
			if !ok {
				return nil, 0, fmt.Errorf("[%d] must be a string", i)
			}
			if err := contextString(f, s); err != nil {
				return nil, 0, fmt.Errorf("[%d] %v", i, err)
			}
			ss[i] = s
		}
		return normList(f, ss), len(a), nil
	}
}

func contextString(f Field, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("must be valid UTF-8")
	}
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return fmt.Errorf("must not contain control characters")
	}
	if f.Type == TypeIdentifier || f.Type == TypeIdentifierList {
		if s == "" || len(s) > MaxIdentifierLength {
			return fmt.Errorf("identifiers must have 1 to %d bytes", MaxIdentifierLength)
		}
		return nil
	}
	if utf8.RuneCountInString(s) > MaxValueLength {
		return fmt.Errorf("exceeds %d characters", MaxValueLength)
	}
	return nil
}

// norm1 normalizes a value of field f (MATCH §5.6): NFC, plus a
// locale-independent case fold for case-insensitive fields. Identifiers are
// compared exactly.
func norm1(f Field, s string) string {
	switch {
	case f.Type == TypeIdentifier || f.Type == TypeIdentifierList:
		return s
	case f.CaseInsensitive:
		return folder.String(NFC(s))
	}
	return NFC(s)
}

// normList normalizes and de-duplicates a list, keeping first-seen order.
func normList(f Field, ss []string) []string {
	out := make([]string, 0, len(ss))
	seen := map[string]bool{}
	for _, s := range ss {
		n := norm1(f, s)
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// Evaluation is the result of evaluating a matching document: the overall
// value, the fields of conditions that evaluated true (used for the
// deterministic Tier 2 ordering, MATCH §9.2), and the fields whose absence
// made a condition unknown (reported so an integration can supply them).
type Evaluation struct {
	Result        Tri
	MatchedFields []string
	UnknownFields []string
}

// Evaluate evaluates a matching document that passed ValidateMatch against c
// (MATCH §6, EvaluateCondition). A document that is not valid evaluates to
// Unknown with ok false and is never partially evaluated (MATCH §17.3).
func Evaluate(doc any, c *Context) (Evaluation, bool) {
	if err := ValidateMatch(doc, "$"); err != nil {
		return Evaluation{Result: Unknown}, false
	}
	m := doc.(map[string]any)
	matched, unknown := map[string]bool{}, map[string]bool{}
	r := evalNode(m["expression"], c, matched, unknown)
	return Evaluation{Result: r, MatchedFields: keys(matched), UnknownFields: keys(unknown)}, true
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// evalNode applies Kleene three-valued logic (MATCH §6.3). Every child is
// evaluated (no short-circuit) so the matched/unknown field sets do not depend
// on condition order.
func evalNode(n any, c *Context, matched, unknown map[string]bool) Tri {
	m := n.(map[string]any)
	switch op := m["operator"].(string); op {
	case OpAlways:
		return True
	case OpAll:
		out := True
		for _, x := range m["conditions"].([]any) {
			switch evalNode(x, c, matched, unknown) {
			case False:
				out = False
			case Unknown:
				if out == True {
					out = Unknown
				}
			}
		}
		return out
	case OpAny:
		out := False
		for _, x := range m["conditions"].([]any) {
			switch evalNode(x, c, matched, unknown) {
			case True:
				out = True
			case Unknown:
				if out == False {
					out = Unknown
				}
			}
		}
		return out
	case OpNot:
		// Fields matched under a negation are not positive matches.
		sub := map[string]bool{}
		switch evalNode(m["condition"], c, sub, unknown) {
		case True:
			return False
		case False:
			return True
		}
		return Unknown
	default:
		name := m["field"].(string)
		r := evalField(fields[name], op, m["value"], c)
		switch r {
		case True:
			matched[name] = true
		case Unknown:
			unknown[name] = true
		}
		return r
	}
}

// evalField evaluates one field condition (MATCH §5.4, §5.9):
//   - missing field: unknown, except exists, which is false;
//   - null (known to have no value): exists false, not_equals true, every
//     other operator false;
//   - empty string and empty list are ordinary known values;
//   - a value of the wrong type cannot occur (BuildContext rejects it) and
//     evaluates to unknown defensively.
func evalField(f Field, op string, want any, c *Context) Tri {
	v, known := c.values[f.Name]
	if op == OpExists {
		present := known && v != nil
		return triOf(present == want.(bool))
	}
	if !known {
		return Unknown
	}
	if v == nil {
		return triOf(op == OpNotEq)
	}
	switch f.Type {
	case TypeText, TypeIdentifier:
		s, ok := v.(string)
		if !ok {
			return Unknown
		}
		switch op {
		case OpEquals:
			return triOf(s == norm1(f, want.(string)))
		case OpNotEq:
			return triOf(s != norm1(f, want.(string)))
		case OpContain:
			return triOf(strings.Contains(s, norm1(f, want.(string))))
		case OpPrefix:
			return triOf(strings.HasPrefix(s, norm1(f, want.(string))))
		case OpSuffix:
			return triOf(strings.HasSuffix(s, norm1(f, want.(string))))
		case OpIn:
			for _, x := range want.([]any) {
				if s == norm1(f, x.(string)) {
					return True
				}
			}
			return False
		}
	default:
		list, ok := v.([]string)
		if !ok {
			return Unknown
		}
		has := map[string]bool{}
		for _, s := range list {
			has[s] = true
		}
		switch op {
		case OpContain:
			return triOf(has[norm1(f, want.(string))])
		case OpAnyOf:
			for _, x := range want.([]any) {
				if has[norm1(f, x.(string))] {
					return True
				}
			}
			return False
		case OpAllOf:
			for _, x := range want.([]any) {
				if !has[norm1(f, x.(string))] {
					return False
				}
			}
			return True
		}
	}
	return Unknown // unreachable for validated documents
}
