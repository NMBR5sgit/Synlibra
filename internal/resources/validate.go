// Package resources implements the resource lifecycle (Phase 5): the RPS
// resource envelope and payload validation, the lifecycle transition table,
// revisioning, dependencies, attachments and the retrieval profile (R-10,
// R-15). Every operation authorizes through internal/authorization inside the
// same transaction as the change it makes.
package resources

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/rules"
)

// Shape lists an object's required and optional properties. Every object the
// validator accepts is described here and kept equal to the $defs of
// schemas/resource/1.0.0/*.schema.json by TestShapesMatchSchemas.
type Shape struct {
	Required []string
	Optional []string
}

// Shapes maps schema $defs names to object shapes.
var Shapes = map[string]Shape{
	// RPS §17.1 envelope.
	"envelope":      {Required: []string{"format", "format_version", "resource", "dependencies", "attachments", "payload"}},
	"resource":      {Required: []string{"id", "type", "name", "version", "revision_id", "revision_sequence", "created_at", "updated_at", "publisher", "tags", "license", "compatibility"}, Optional: []string{"description"}},
	"publisher":     {Required: []string{"id", "name"}, Optional: []string{"homepage"}},
	"license":       {Required: []string{"spdx", "url"}},
	"compatibility": {Required: []string{"minimum_core_version", "maximum_core_version"}, Optional: []string{"required_features"}},
	"dependency":    {Required: []string{"resource_id", "version_constraint", "required", "pinned_revision_id"}, Optional: []string{"publisher_id"}},
	"attachment":    {Required: []string{"name", "path", "sha256", "size", "media_type", "required"}},
	// RPS §7 payloads (payloads.schema.json).
	"standing_rule":                {Required: []string{"rule"}},
	"standing_rule.rule":           {Required: []string{"rule_id", "instruction", "priority", "tier", "matching", "behavior"}},
	"standing_rule.behavior":       {Required: []string{"enforcement", "conflict_handling"}, Optional: []string{"unknown_context"}},
	"fact":                         {Required: []string{"fact"}},
	"fact.fact":                    {Required: []string{"fact_id", "value", "value_type"}, Optional: []string{"unit", "description", "validity"}},
	"fact.validity":                {Required: []string{"effective_from", "effective_until"}},
	"skill":                        {Required: []string{"skill"}},
	"skill.skill":                  {Required: []string{"skill_id", "summary", "instructions", "activation", "host_requirements"}},
	"skill.activation":             {Required: []string{"mode", "matching_rule_ids"}},
	"skill.host_requirements":      {Required: []string{"required_capabilities", "optional_capabilities"}},
	"tool_definition":              {Required: []string{"tool"}},
	"tool_definition.tool":         {Required: []string{"tool_id", "description", "input_schema", "output_schema", "execution"}},
	"tool_definition.execution":    {Required: []string{"mode", "handler_id"}},
	"mcp_server":                   {Required: []string{"mcp_server"}},
	"mcp_server.mcp_server":        {Required: []string{"server_id", "transport", "command", "arguments", "environment", "connection_policy"}},
	"mcp_server.connection_policy": {Required: []string{"require_explicit_approval", "allow_remote"}},
	"workflow":                     {Required: []string{"workflow"}},
	"workflow.workflow":            {Required: []string{"workflow_id", "description", "steps", "entry_step"}},
	"workflow.step":                {Required: []string{"id", "type", "resource_id", "configuration"}},
	"collection":                   {Required: []string{"collection"}},
	"collection.collection":        {Required: []string{"mode", "description", "members", "query"}},
	"collection.member":            {Required: []string{"resource_id", "required"}},
	"collection.query":             {Optional: []string{"resource_types", "lifecycle_states", "tags_all"}},
	"document":                     {Required: []string{"document"}},
	"document.document":            {Required: []string{"format", "content"}},
	"template":                     {Required: []string{"template"}},
	"template.template":            {Required: []string{"template_id", "format", "content", "variables"}},
	"template.variable":            {Required: []string{"type", "required"}},
	"configuration":                {Required: []string{"configuration"}},
	"configuration.configuration":  {Required: []string{"configuration_id", "schema", "values"}},
	// Core-local retrieval profile (R-10), not part of the portable envelope.
	"retrieval": {Optional: []string{"tier", "priority", "matching", "triggers", "lexical", "unknown_context", "conflict_group", "conflicts_with", "supersedes"}},
}

// validationError is a content validation failure at a JSON path. It becomes
// CORE.RESOURCE.INVALID_CONTENT with details {path, reason}; values are never
// echoed.
type validationError struct{ path, reason string }

func (e *validationError) Error() string { return e.path + ": " + e.reason }

func bad(path, format string, a ...any) error {
	return &validationError{path: path, reason: fmt.Sprintf(format, a...)}
}

// toWire converts validation failures to the registered wire error.
func toWire(err error) error {
	switch e := err.(type) {
	case nil:
		return nil
	case *validationError:
		return errs.New(errs.ResourceInvalidContent, "resource content failed validation").
			WithDetails(map[string]any{"path": e.path, "reason": e.reason})
	case *rules.Error:
		return errs.New(errs.ResourceInvalidContent, "resource content failed validation").
			WithDetails(map[string]any{"path": e.Path, "reason": e.Reason})
	}
	return err
}

// object checks that x is an object with exactly the shape's properties.
func object(x any, path, shape string) (map[string]any, error) {
	sh, ok := Shapes[shape]
	if !ok {
		panic("resources: unknown shape " + shape)
	}
	m, ok := x.(map[string]any)
	if !ok {
		return nil, bad(path, "must be an object")
	}
	allowed := map[string]bool{}
	for _, k := range sh.Required {
		allowed[k] = true
		if _, ok := m[k]; !ok {
			return nil, bad(path+"."+k, "is required")
		}
	}
	for _, k := range sh.Optional {
		allowed[k] = true
	}
	var unknown []string
	for k := range m {
		if !allowed[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, bad(path+"."+unknown[0], "unknown property")
	}
	return m, nil
}

type textOpt struct {
	min, max  int // rune counts
	multiline bool
	nullable  bool
}

// text validates a string property; ok=false means absent or null.
func text(m map[string]any, k, path string, o textOpt) (string, bool, error) {
	p := path + "." + k
	v, present := m[k]
	if !present || v == nil {
		if v == nil && present && !o.nullable {
			return "", false, bad(p, "must be a string")
		}
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, bad(p, "must be a string")
	}
	return s, true, checkText(s, p, o)
}

func checkText(s, p string, o textOpt) error {
	n := utf8.RuneCountInString(s)
	if n < o.min {
		if o.min == 1 {
			return bad(p, "must not be empty")
		}
		return bad(p, "must have at least %d characters", o.min)
	}
	if o.max > 0 && n > o.max {
		return bad(p, "exceeds %d characters", o.max)
	}
	for _, r := range s {
		if unicode.IsControl(r) && !(o.multiline && (r == '\n' || r == '\r' || r == '\t')) {
			return bad(p, "must not contain control characters")
		}
	}
	return nil
}

func reqText(m map[string]any, k, path string, min, max int) (string, error) {
	s, _, err := text(m, k, path, textOpt{min: min, max: max})
	return s, err
}

// identRe is the stable-identifier grammar for rule_id, fact_id, tool_id,
// handler_id, step IDs etc. (R-15).
var identRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)

func ident(m map[string]any, k, path string) (string, error) {
	s, ok := m[k].(string)
	if !ok || !identRe.MatchString(s) {
		return "", bad(path+"."+k, "must be an identifier ([A-Za-z0-9][A-Za-z0-9._:/-]*, at most 256 characters)")
	}
	return s, nil
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// IsUUIDv7 reports whether s is a canonical lowercase UUIDv7 (RPS §4.1).
func IsUUIDv7(s string) bool { return uuidRe.MatchString(s) }

func uuidOrNull(v any, p string) (*string, error) {
	if v == nil {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok || !IsUUIDv7(s) {
		return nil, bad(p, "must be a lowercase UUIDv7 or null")
	}
	return &s, nil
}

func boolean(m map[string]any, k, path string) (bool, error) {
	b, ok := m[k].(bool)
	if !ok {
		return false, bad(path+"."+k, "must be a boolean")
	}
	return b, nil
}

// integer accepts JSON numbers with an integral value in [min, max].
func integer(v any, p string, min, max int64) (int64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, bad(p, "must be an integer")
	}
	if i, err := strconv.ParseInt(string(n), 10, 64); err == nil {
		if i < min || i > max {
			return 0, bad(p, "must be between %d and %d", min, max)
		}
		return i, nil
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || f != math.Trunc(f) {
		return 0, bad(p, "must be an integer")
	}
	if f < float64(min) || f > float64(max) {
		return 0, bad(p, "must be between %d and %d", min, max)
	}
	return int64(f), nil
}

type listOpt struct {
	maxItems    int
	item        textOpt
	ident       bool
	unique      bool
	allowedVals map[string]bool
}

func stringList(v any, p string, o listOpt) ([]string, error) {
	a, ok := v.([]any)
	if !ok {
		return nil, bad(p, "must be an array")
	}
	if o.maxItems > 0 && len(a) > o.maxItems {
		return nil, bad(p, "has more than %d items", o.maxItems)
	}
	out := make([]string, 0, len(a))
	seen := map[string]bool{}
	for i, x := range a {
		ip := fmt.Sprintf("%s[%d]", p, i)
		s, ok := x.(string)
		if !ok {
			return nil, bad(ip, "must be a string")
		}
		if o.ident && !identRe.MatchString(s) {
			return nil, bad(ip, "must be an identifier")
		}
		if !o.ident {
			if err := checkText(s, ip, o.item); err != nil {
				return nil, err
			}
		}
		if o.allowedVals != nil && !o.allowedVals[s] {
			return nil, bad(ip, "is not a registered value")
		}
		if o.unique && seen[s] {
			return nil, bad(ip, "duplicate value")
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

func timestampOrNull(v any, p string) (*string, error) {
	if v == nil {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok {
		return nil, bad(p, "must be a UTC RFC 3339 timestamp or null")
	}
	if _, err := clock.Parse(s); err != nil {
		return nil, bad(p, "must be a UTC RFC 3339 timestamp or null")
	}
	return &s, nil
}

func oneOf(m map[string]any, k, path string, vals ...string) (string, error) {
	s, _ := m[k].(string)
	for _, v := range vals {
		if s == v {
			return s, nil
		}
	}
	return "", bad(path+"."+k, "must be one of %s", strings.Join(vals, ", "))
}

// httpsURL validates an absolute https URL with a host.
func httpsURL(s, p string) error {
	if len(s) > 2048 {
		return bad(p, "exceeds 2048 characters")
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return bad(p, "must be an https URL")
	}
	return nil
}

// noRemoteRefs rejects "$ref" values that are not local JSON pointers in
// embedded schemas, so validation can never trigger network lookups (RPS §8,
// MATCH §5.1).
func noRemoteRefs(v any, p string) error {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if k == "$ref" || k == "$dynamicRef" || k == "$id" {
				if s, ok := t[k].(string); !ok || !strings.HasPrefix(s, "#") {
					return bad(p+"."+k, "only local references (#...) are permitted")
				}
			}
			if err := noRemoteRefs(t[k], p+"."+k); err != nil {
				return err
			}
		}
	case []any:
		for i, x := range t {
			if err := noRemoteRefs(x, fmt.Sprintf("%s[%d]", p, i)); err != nil {
				return err
			}
		}
	}
	return nil
}
