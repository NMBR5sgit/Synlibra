package resources

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/NMBR5sgit/Synlibra/internal/rules"
)

// payloadSpec registers a resource type: its payload's single top-level key
// and its validator (RPS §6-7). A handler validates; it never executes.
type payloadSpec struct {
	key      string
	validate func(m map[string]any, p string, d *Document) error
}

var payloads map[string]payloadSpec

// Registered in init: validateCollection consults the registry itself.
func init() {
	payloads = map[string]payloadSpec{
		"standing_rule":   {"rule", validateRule},
		"fact":            {"fact", validateFact},
		"skill":           {"skill", validateSkill},
		"tool_definition": {"tool", validateTool},
		"mcp_server":      {"mcp_server", validateMCP},
		"workflow":        {"workflow", validateWorkflow},
		"collection":      {"collection", validateCollection},
		"document":        {"document", validateDocument},
		"template":        {"template", validateTemplate},
		"configuration":   {"configuration", validateConfiguration},
	}
}

// Lifecycle states (DB §4.7).
var TrustLevels = []string{"untrusted", "verified", "locally_trusted", "organization_trusted", "system_trusted"}

var LifecycleStates = []string{"draft", "pending_validation", "active", "inactive", "archived", "quarantined", "deprecated", "deleted"}

func validatePayload(d *Document) error {
	spec := payloads[d.Type]
	top, err := object(d.Payload, "$.payload", d.Type)
	if err != nil {
		return err
	}
	p := "$.payload." + spec.key
	m, ok := top[spec.key].(map[string]any)
	if !ok {
		return bad(p, "must be an object")
	}
	return spec.validate(m, p, d)
}

const maxInstruction = 16384

func validateRule(x map[string]any, p string, d *Document) error {
	m, err := object(x, p, "standing_rule.rule")
	if err != nil {
		return err
	}
	if _, err := ident(m, "rule_id", p); err != nil {
		return err
	}
	if _, _, err := text(m, "instruction", p, textOpt{min: 1, max: maxInstruction, multiline: true}); err != nil {
		return err
	}
	prio, err := integer(m["priority"], p+".priority", 0, 1000)
	if err != nil {
		return err
	}
	tier, err := integer(m["tier"], p+".tier", 1, 2)
	if err != nil {
		return err
	}
	if err := rules.ValidateMatch(m["matching"], p+".matching"); err != nil {
		return err
	}
	bp := p + ".behavior"
	b, err := object(m["behavior"], bp, "standing_rule.behavior")
	if err != nil {
		return err
	}
	// Registered behavior identifiers (RPS §7.1, R-15). enforcement is the
	// author's declaration only; organizational authority comes from
	// verified policy, never from this field (RPS §7.1 last paragraph).
	if _, err := oneOf(b, "enforcement", bp, "mandatory", "advisory"); err != nil {
		return err
	}
	if _, err := oneOf(b, "conflict_handling", bp, "surface_conflict"); err != nil {
		return err
	}
	if _, ok := b["unknown_context"]; ok {
		u, err := oneOf(b, "unknown_context", bp, "apply", "exclude", "require_clarification", "fail")
		if err != nil {
			return err
		}
		if tier == 1 && u == "exclude" {
			// MATCH §6.4: a mandatory rule cannot be silently excluded
			// because context is incomplete.
			return bad(bp+".unknown_context", "Tier 1 rules cannot be excluded on unknown context")
		}
	}
	uc, _ := b["unknown_context"].(string)
	d.Rule = &RuleInfo{Tier: int(tier), Priority: int(prio), Matching: m["matching"], UnknownContext: uc}
	return nil
}

func validateFact(x map[string]any, p string, _ *Document) error {
	m, err := object(x, p, "fact.fact")
	if err != nil {
		return err
	}
	if _, err := ident(m, "fact_id", p); err != nil {
		return err
	}
	vt, err := oneOf(m, "value_type", p, "string", "integer", "number", "boolean", "object", "array")
	if err != nil {
		return err
	}
	v := m["value"]
	okType := false
	switch vt {
	case "string":
		_, okType = v.(string)
	case "integer":
		_, ierr := integer(v, p+".value", -(1 << 53), 1<<53)
		okType = ierr == nil
	case "number":
		_, okType = v.(json.Number)
	case "boolean":
		_, okType = v.(bool)
	case "object":
		_, okType = v.(map[string]any)
	case "array":
		_, okType = v.([]any)
	}
	if !okType {
		return bad(p+".value", "does not match value_type %q", vt)
	}
	if _, _, err := text(m, "unit", p, textOpt{min: 1, max: 64, nullable: true}); err != nil {
		return err
	}
	if _, _, err := text(m, "description", p, textOpt{max: 8192, multiline: true}); err != nil {
		return err
	}
	if vx, ok := m["validity"]; ok {
		vp := p + ".validity"
		vm, err := object(vx, vp, "fact.validity")
		if err != nil {
			return err
		}
		from, err := timestampOrNull(vm["effective_from"], vp+".effective_from")
		if err != nil {
			return err
		}
		until, err := timestampOrNull(vm["effective_until"], vp+".effective_until")
		if err != nil {
			return err
		}
		if from != nil && until != nil && *from >= *until {
			return bad(vp+".effective_until", "must be later than effective_from")
		}
	}
	return nil
}

func validateSkill(x map[string]any, p string, _ *Document) error {
	m, err := object(x, p, "skill.skill")
	if err != nil {
		return err
	}
	if _, err := ident(m, "skill_id", p); err != nil {
		return err
	}
	if _, _, err := text(m, "summary", p, textOpt{min: 1, max: 1024}); err != nil {
		return err
	}
	if _, _, err := text(m, "instructions", p, textOpt{min: 1, max: 60000, multiline: true}); err != nil {
		return err
	}
	ap := p + ".activation"
	a, err := object(m["activation"], ap, "skill.activation")
	if err != nil {
		return err
	}
	if _, err := oneOf(a, "mode", ap, "always", "conditional", "manual"); err != nil {
		return err
	}
	if _, err := stringList(a["matching_rule_ids"], ap+".matching_rule_ids", listOpt{maxItems: 64, ident: true, unique: true}); err != nil {
		return err
	}
	hp := p + ".host_requirements"
	h, err := object(m["host_requirements"], hp, "skill.host_requirements")
	if err != nil {
		return err
	}
	req, err := stringList(h["required_capabilities"], hp+".required_capabilities", listOpt{maxItems: 64, ident: true, unique: true})
	if err != nil {
		return err
	}
	opt, err := stringList(h["optional_capabilities"], hp+".optional_capabilities", listOpt{maxItems: 64, ident: true, unique: true})
	if err != nil {
		return err
	}
	for i, o := range opt {
		for _, r := range req {
			if o == r {
				return bad(fmt.Sprintf("%s.optional_capabilities[%d]", hp, i), "is also a required capability")
			}
		}
	}
	return nil
}

func validateTool(x map[string]any, p string, _ *Document) error {
	m, err := object(x, p, "tool_definition.tool")
	if err != nil {
		return err
	}
	if _, err := ident(m, "tool_id", p); err != nil {
		return err
	}
	if _, _, err := text(m, "description", p, textOpt{min: 1, max: 8192, multiline: true}); err != nil {
		return err
	}
	for _, k := range []string{"input_schema", "output_schema"} {
		s, ok := m[k].(map[string]any)
		if !ok {
			return bad(p+"."+k, "must be a JSON Schema object")
		}
		if err := noRemoteRefs(s, p+"."+k); err != nil {
			return err
		}
	}
	if in := m["input_schema"].(map[string]any); in["type"] != "object" {
		return bad(p+".input_schema.type", "must be \"object\"")
	}
	ep := p + ".execution"
	e, err := object(m["execution"], ep, "tool_definition.execution")
	if err != nil {
		return err
	}
	// Execution only through an explicitly registered handler; a definition
	// cannot name an executable or a shell command (RPS §7.4).
	if _, err := oneOf(e, "mode", ep, "external"); err != nil {
		return err
	}
	_, err = ident(e, "handler_id", ep)
	return err
}

var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
var credentialRefRe = regexp.MustCompile(`^credential_ref:[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)
var secretishKey = regexp.MustCompile(`(?i)(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE|SESSION)`)

func validateMCP(x map[string]any, p string, _ *Document) error {
	m, err := object(x, p, "mcp_server.mcp_server")
	if err != nil {
		return err
	}
	if _, err := ident(m, "server_id", p); err != nil {
		return err
	}
	// Only stdio is registered; remote transports need their own security
	// requirements (RPS §7.5).
	if _, err := oneOf(m, "transport", p, "stdio"); err != nil {
		return err
	}
	if _, _, err := text(m, "command", p, textOpt{min: 1, max: 1024}); err != nil {
		return err
	}
	if _, err := stringList(m["arguments"], p+".arguments", listOpt{maxItems: 256, item: textOpt{max: 4096}}); err != nil {
		return err
	}
	ep := p + ".environment"
	env, ok := m["environment"].(map[string]any)
	if !ok {
		return bad(ep, "must be an object")
	}
	if len(env) > 128 {
		return bad(ep, "has more than 128 entries")
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		kp := ep + "." + k
		if !envKeyRe.MatchString(k) {
			return bad(kp, "is not a valid environment variable name")
		}
		s, ok := env[k].(string)
		if !ok {
			return bad(kp, "must be a string")
		}
		if err := checkText(s, kp, textOpt{max: 4096}); err != nil {
			return err
		}
		// Secrets are never embedded: credential-like variables must use a
		// protected credential reference resolved by the installation.
		if secretishKey.MatchString(k) && !credentialRefRe.MatchString(s) {
			return bad(kp, "credential-like variables must use a credential_ref:<id> reference")
		}
	}
	cp := p + ".connection_policy"
	c, err := object(m["connection_policy"], cp, "mcp_server.connection_policy")
	if err != nil {
		return err
	}
	if _, err := boolean(c, "require_explicit_approval", cp); err != nil {
		return err
	}
	remote, err := boolean(c, "allow_remote", cp)
	if err != nil {
		return err
	}
	if remote {
		return bad(cp+".allow_remote", "remote connections are not supported by the stdio transport")
	}
	return nil
}

var workflowStepTypes = []string{"instruction", "validation", "resource", "acknowledgment"}

func validateWorkflow(x map[string]any, p string, _ *Document) error {
	m, err := object(x, p, "workflow.workflow")
	if err != nil {
		return err
	}
	if _, err := ident(m, "workflow_id", p); err != nil {
		return err
	}
	if _, _, err := text(m, "description", p, textOpt{max: 8192, multiline: true}); err != nil {
		return err
	}
	steps, ok := m["steps"].([]any)
	if !ok || len(steps) == 0 || len(steps) > 256 {
		return bad(p+".steps", "must be an array of 1 to 256 steps")
	}
	ids := map[string]bool{}
	for i, s := range steps {
		sp := fmt.Sprintf("%s.steps[%d]", p, i)
		sm, err := object(s, sp, "workflow.step")
		if err != nil {
			return err
		}
		id, err := ident(sm, "id", sp)
		if err != nil {
			return err
		}
		if ids[id] {
			return bad(sp+".id", "duplicate step id")
		}
		ids[id] = true
		typ, err := oneOf(sm, "type", sp, workflowStepTypes...)
		if err != nil {
			return err
		}
		rid, err := uuidOrNull(sm["resource_id"], sp+".resource_id")
		if err != nil {
			return err
		}
		if typ == "resource" && rid == nil {
			return bad(sp+".resource_id", "is required for resource steps")
		}
		if _, ok := sm["configuration"].(map[string]any); !ok {
			return bad(sp+".configuration", "must be an object")
		}
	}
	entry, _ := m["entry_step"].(string)
	if !ids[entry] {
		return bad(p+".entry_step", "must name an existing step")
	}
	return nil
}

func validateCollection(x map[string]any, p string, d *Document) error {
	m, err := object(x, p, "collection.collection")
	if err != nil {
		return err
	}
	mode, err := oneOf(m, "mode", p, "static", "dynamic")
	if err != nil {
		return err
	}
	if _, _, err := text(m, "description", p, textOpt{max: 8192, multiline: true}); err != nil {
		return err
	}
	members, ok := m["members"].([]any)
	if !ok {
		return bad(p+".members", "must be an array")
	}
	if len(members) > 1000 {
		return bad(p+".members", "has more than 1000 items")
	}
	seen := map[string]bool{}
	for i, x := range members {
		mp := fmt.Sprintf("%s.members[%d]", p, i)
		mm, err := object(x, mp, "collection.member")
		if err != nil {
			return err
		}
		id, _ := mm["resource_id"].(string)
		if !IsUUIDv7(id) {
			return bad(mp+".resource_id", "must be a lowercase UUIDv7")
		}
		if seen[id] {
			return bad(mp+".resource_id", "duplicate member")
		}
		seen[id] = true
		req, err := boolean(mm, "required", mp)
		if err != nil {
			return err
		}
		d.Members = append(d.Members, Member{ResourceID: id, Required: req})
	}
	q := m["query"]
	switch mode {
	case "static":
		if q != nil {
			return bad(p+".query", "must be null for static collections")
		}
	case "dynamic":
		if len(members) > 0 {
			return bad(p+".members", "must be empty for dynamic collections")
		}
		qp := p + ".query"
		qm, err := object(q, qp, "collection.query")
		if err != nil {
			return err
		}
		if len(qm) == 0 {
			return bad(qp, "must constrain at least one of resource_types, lifecycle_states, tags_all")
		}
		allowed := func(vals []string) map[string]bool {
			out := map[string]bool{}
			for _, v := range vals {
				out[v] = true
			}
			return out
		}
		for k, vals := range map[string]map[string]bool{"resource_types": allowed(sortedTypes()), "lifecycle_states": allowed(LifecycleStates), "tags_all": nil} {
			if v, ok := qm[k]; ok {
				if _, err := stringList(v, qp+"."+k, listOpt{maxItems: 32, unique: true, item: textOpt{min: 1, max: 128}, allowedVals: vals}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateDocument(x map[string]any, p string, _ *Document) error {
	m, err := object(x, p, "document.document")
	if err != nil {
		return err
	}
	if _, err := oneOf(m, "format", p, "markdown", "text"); err != nil {
		return err
	}
	s, ok := m["content"].(string)
	if !ok {
		return bad(p+".content", "must be a string")
	}
	return checkText(s, p+".content", textOpt{max: MaxInlineContent, multiline: true})
}

var varNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func validateTemplate(x map[string]any, p string, _ *Document) error {
	m, err := object(x, p, "template.template")
	if err != nil {
		return err
	}
	if _, err := ident(m, "template_id", p); err != nil {
		return err
	}
	if _, err := oneOf(m, "format", p, "text", "markdown"); err != nil {
		return err
	}
	content, ok := m["content"].(string)
	if !ok {
		return bad(p+".content", "must be a string")
	}
	if err := checkText(content, p+".content", textOpt{max: MaxInlineContent, multiline: true}); err != nil {
		return err
	}
	vp := p + ".variables"
	vars, ok := m["variables"].(map[string]any)
	if !ok {
		return bad(vp, "must be an object")
	}
	if len(vars) > 128 {
		return bad(vp, "has more than 128 variables")
	}
	for name, v := range vars {
		np := vp + "." + name
		if !varNameRe.MatchString(name) {
			return bad(np, "is not a valid variable name")
		}
		vm, err := object(v, np, "template.variable")
		if err != nil {
			return err
		}
		if _, err := oneOf(vm, "type", np, "string", "integer", "number", "boolean"); err != nil {
			return err
		}
		if _, err := boolean(vm, "required", np); err != nil {
			return err
		}
	}
	// Non-executable interpolation: {{name}} only, every name declared
	// (RPS §7.9). Anything else between braces is rejected.
	rest := content
	for {
		i := strings.Index(rest, "{{")
		if i < 0 {
			break
		}
		j := strings.Index(rest[i+2:], "}}")
		if j < 0 {
			return bad(p+".content", "unterminated placeholder")
		}
		name := rest[i+2 : i+2+j]
		if !varNameRe.MatchString(name) {
			return bad(p+".content", "placeholders must be {{variable_name}}")
		}
		if _, ok := vars[name]; !ok {
			return bad(p+".content", "placeholder references an undeclared variable")
		}
		rest = rest[i+2+j+2:]
	}
	if strings.Contains(rest, "}}") {
		return bad(p+".content", "unbalanced placeholder braces")
	}
	return nil
}

func validateConfiguration(x map[string]any, p string, _ *Document) error {
	m, err := object(x, p, "configuration.configuration")
	if err != nil {
		return err
	}
	if _, err := ident(m, "configuration_id", p); err != nil {
		return err
	}
	schema, ok := m["schema"].(map[string]any)
	if !ok {
		return bad(p+".schema", "must be a JSON Schema object")
	}
	if err := checkSchema(schema, p+".schema", 0); err != nil {
		return err
	}
	if _, ok := m["values"].(map[string]any); !ok {
		return bad(p+".values", "must be an object")
	}
	return validateValue(schema, m["values"], p+".values")
}
