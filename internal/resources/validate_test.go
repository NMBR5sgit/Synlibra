package resources

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

const ruleExpr = `{"language":"synlibra.match","version":"1.0.0","expression":{"operator":"always"}}`

// samplePayloads holds one valid payload per registered type (RPS §7).
var samplePayloads = map[string]string{
	"standing_rule": `{"rule":{"rule_id":"code.review.no_silent_data_loss","instruction":"Do not silently discard user data.",
		"priority":100,"tier":%TIER%,"matching":` + ruleExpr + `,"behavior":{"enforcement":"mandatory","conflict_handling":"surface_conflict"}}}`,
	"fact": `{"fact":{"fact_id":"example.product.default_timeout","value":30,"value_type":"integer","unit":"seconds",
		"description":"Default timeout.","validity":{"effective_from":null,"effective_until":null}}}`,
	"skill": `{"skill":{"skill_id":"example.document.analysis","summary":"Analyze documents.","instructions":"Follow the procedure.",
		"activation":{"mode":"conditional","matching_rule_ids":[]},"host_requirements":{"required_capabilities":[],"optional_capabilities":[]}}}`,
	"tool_definition": `{"tool":{"tool_id":"example.search","description":"Search an approved index.",
		"input_schema":{"type":"object","properties":{"query":{"type":"string","minLength":1}},"required":["query"],"additionalProperties":false},
		"output_schema":{"type":"object"},"execution":{"mode":"external","handler_id":"example.search.handler"}}}`,
	"mcp_server": `{"mcp_server":{"server_id":"example.internal","transport":"stdio","command":"approved-server-command","arguments":[],
		"environment":{"LOG_LEVEL":"info","API_TOKEN":"credential_ref:example.token"},"connection_policy":{"require_explicit_approval":true,"allow_remote":false}}}`,
	"workflow": `{"workflow":{"workflow_id":"example.document.review","description":"Review a document.",
		"steps":[{"id":"inspect","type":"instruction","resource_id":null,"configuration":{}},{"id":"validate","type":"validation","resource_id":null,"configuration":{}}],
		"entry_step":"inspect"}}`,
	"collection": `{"collection":{"mode":"dynamic","description":"Security rules.","members":[],
		"query":{"resource_types":["standing_rule"],"lifecycle_states":["active"],"tags_all":["security"]}}}`,
	"document": `{"document":{"format":"markdown","content":"# Title\n\nBody."}}`,
	"template": `{"template":{"template_id":"example.email.summary","format":"text","content":"Summary: {{summary}}",
		"variables":{"summary":{"type":"string","required":true}}}}`,
	"configuration": `{"configuration":{"configuration_id":"example.application.settings",
		"schema":{"type":"object","properties":{"timeout_seconds":{"type":"integer","minimum":1,"maximum":300}},"additionalProperties":false},
		"values":{"timeout_seconds":30}}}`,
}

func docText(typ, name, payload, deps, attachments string) string {
	return `{"format":"synlibra.resource","format_version":"1.0.0","resource":{"type":"` + typ + `","name":"` + name + `",
		"description":"A concise description.","version":"1.0.0","publisher":{"id":"example.publisher","name":"Example Publisher"},
		"tags":["example"],"license":{"spdx":"MIT","url":null},
		"compatibility":{"minimum_core_version":"1.0.0","maximum_core_version":null,"required_features":["resource.revisions"]}},
		"dependencies":` + deps + `,"attachments":` + attachments + `,"payload":` + payload + `}`
}

func sample(typ string) string {
	return strings.ReplaceAll(samplePayloads[typ], "%TIER%", "2")
}

func tree(t *testing.T, s string) any {
	t.Helper()
	v, err := canonjson.Decode([]byte(s), 0)
	if err != nil {
		t.Fatalf("decode: %v\n%s", err, s)
	}
	return v
}

func TestEveryRegisteredTypeHasAValidSample(t *testing.T) {
	v := NewValidator(nil)
	if len(Types()) != 10 {
		t.Fatalf("RPS §6 registers 10 types, have %v", Types())
	}
	for _, typ := range Types() {
		d, err := v.Parse(tree(t, docText(typ, "Example "+typ, sample(typ), `[]`, `[]`)))
		if err != nil {
			t.Errorf("%s: %v", typ, err)
			continue
		}
		if d.Type != typ || len(d.Canonical) == 0 {
			t.Errorf("%s: bad document %+v", typ, d)
		}
	}
}

func mustInvalid(t *testing.T, name, doc, wantPath string) {
	t.Helper()
	_, err := NewValidator(nil).Parse(tree(t, doc))
	var e *errs.E
	if !errors.As(err, &e) || e.Code != errs.ResourceInvalidContent {
		t.Errorf("%s: want INVALID_CONTENT, got %v", name, err)
		return
	}
	if p, _ := e.Details["path"].(string); wantPath != "" && !strings.HasPrefix(p, wantPath) {
		t.Errorf("%s: path %q, want prefix %q (%v)", name, p, wantPath, e.Details["reason"])
	}
}

func TestEnvelopeRejections(t *testing.T) {
	ok := docText("fact", "Fact", sample("fact"), `[]`, `[]`)
	rep := func(old, new string) string {
		if !strings.Contains(ok, old) {
			t.Fatalf("fixture lacks %q", old)
		}
		return strings.Replace(ok, old, new, 1)
	}
	cases := []struct{ name, doc, path string }{
		{"wrong format", rep(`"synlibra.resource"`, `"other"`), "$.format"},
		{"wrong format version", rep(`"format_version":"1.0.0"`, `"format_version":"2.0.0"`), "$.format_version"},
		{"unknown top-level", rep(`"payload":`, `"extra":1,"payload":`), "$.extra"},
		{"managed id supplied", rep(`"type":"fact"`, `"id":"019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20","type":"fact"`), "$.resource.id"},
		{"managed revision supplied", rep(`"type":"fact"`, `"revision_sequence":1,"type":"fact"`), "$.resource.revision_sequence"},
		{"unknown resource key", rep(`"type":"fact"`, `"owner":"x","type":"fact"`), "$.resource.owner"},
		{"unregistered type", rep(`"type":"fact"`, `"type":"note"`), "$.resource.type"},
		{"empty name", rep(`"name":"Fact"`, `"name":""`), "$.resource.name"},
		{"long name", rep(`"name":"Fact"`, `"name":"`+strings.Repeat("n", 257)+`"`), "$.resource.name"},
		{"bad semver", rep(`"version":"1.0.0"`, `"version":"1.0"`), "$.resource.version"},
		{"duplicate tags", rep(`"tags":["example"]`, `"tags":["a","a"]`), "$.resource.tags[1]"},
		{"missing publisher", rep(`"publisher":{"id":"example.publisher","name":"Example Publisher"},`, ``), "$.resource.publisher"},
		{"http homepage", rep(`"name":"Example Publisher"}`, `"name":"Example Publisher","homepage":"http://x.invalid"}`), "$.resource.publisher.homepage"},
		{"http license url", rep(`"url":null`, `"url":"http://x.invalid/l"`), "$.resource.license.url"},
		{"bad spdx", rep(`"spdx":"MIT"`, `"spdx":"MIT; rm"`), "$.resource.license.spdx"},
		{"needs newer core", rep(`"minimum_core_version":"1.0.0"`, `"minimum_core_version":"2.0.0"`), "$.resource.compatibility.minimum_core_version"},
		{"max below min", rep(`"maximum_core_version":null`, `"maximum_core_version":"0.9.0"`), "$.resource.compatibility.maximum_core_version"},
		{"unsupported feature", rep(`["resource.revisions"]`, `["quantum.teleport"]`), "$.resource.compatibility.required_features[0]"},
		{"payload not object", rep(`"payload":{"fact"`, `"payload":[],"x":{"fact"`), ""},
		{"payload extra key", rep(`"payload":{"fact":`, `"payload":{"rule":{},"fact":`), "$.payload.rule"},
	}
	for _, c := range cases {
		mustInvalid(t, c.name, c.doc, c.path)
	}
	big := docText("document", "Doc", `{"document":{"format":"text","content":"`+strings.Repeat("x", MaxInlineContent)+`"}}`, `[]`, `[]`)
	mustInvalid(t, "too large", big, "$")
}

func TestDependencyAndAttachmentRejections(t *testing.T) {
	const id = "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a21"
	dep := func(fields string) string {
		return docText("fact", "F", sample("fact"), `[{"resource_id":"`+id+`",`+fields+`}]`, `[]`)
	}
	mustInvalid(t, "bad constraint", dep(`"version_constraint":"latest","required":true,"pinned_revision_id":null`), "$.dependencies[0].version_constraint")
	mustInvalid(t, "missing pinned", dep(`"version_constraint":"^1.0.0","required":true`), "$.dependencies[0].pinned_revision_id")
	mustInvalid(t, "uppercase uuid", strings.Replace(dep(`"version_constraint":"^1.0.0","required":true,"pinned_revision_id":null`), id, strings.ToUpper(id), 1), "$.dependencies[0].resource_id")
	two := `{"resource_id":"` + id + `","version_constraint":"*","required":false,"pinned_revision_id":null}`
	mustInvalid(t, "duplicate dependency", docText("fact", "F", sample("fact"), `[`+two+`,`+two+`]`, `[]`), "$.dependencies[1].resource_id")
	sha := strings.Repeat("ab", 32)
	att := func(path string) string {
		return docText("fact", "F", sample("fact"), `[]`, `[{"name":"ref.pdf","path":"`+path+`","sha256":"`+sha+`","size":10,"media_type":"application/pdf","required":true}]`)
	}
	mustInvalid(t, "attachment path mismatch", att("blobs/sha256/00/00/"+sha), "$.attachments[0].path")
	mustInvalid(t, "attachment traversal", att("../../etc/passwd"), "$.attachments[0].path")
	if _, err := NewValidator(nil).Parse(tree(t, att("blobs/sha256/ab/ab/"+sha))); err != nil {
		t.Fatalf("valid attachment: %v", err)
	}
}

func TestPayloadRejections(t *testing.T) {
	doc := func(typ, payload string) string { return docText(typ, "X", payload, `[]`, `[]`) }
	swap := func(typ, old, new string) string {
		p := sample(typ)
		if !strings.Contains(p, old) {
			t.Fatalf("%s sample lacks %q", typ, old)
		}
		return doc(typ, strings.Replace(p, old, new, 1))
	}
	cases := []struct{ name, doc, path string }{
		{"rule tier 3", swap("standing_rule", `"tier":2`, `"tier":3`), "$.payload.rule.tier"},
		{"rule priority", swap("standing_rule", `"priority":100`, `"priority":1001`), "$.payload.rule.priority"},
		{"rule fractional priority", swap("standing_rule", `"priority":100`, `"priority":10.5`), "$.payload.rule.priority"},
		{"rule empty instruction", swap("standing_rule", `"Do not silently discard user data."`, `""`), "$.payload.rule.instruction"},
		{"rule bad id", swap("standing_rule", `"code.review.no_silent_data_loss"`, `"has space"`), "$.payload.rule.rule_id"},
		{"rule unknown behavior", swap("standing_rule", `"surface_conflict"`, `"pick_first"`), "$.payload.rule.behavior.conflict_handling"},
		{"rule bad matching", swap("standing_rule", `"operator":"always"`, `"operator":"eval"`), "$.payload.rule.matching.expression"},
		{"tier1 exclude unknown", doc("standing_rule", strings.NewReplacer("%TIER%", "1", `"surface_conflict"}`, `"surface_conflict","unknown_context":"exclude"}`).Replace(samplePayloads["standing_rule"])), "$.payload.rule.behavior.unknown_context"},
		{"fact type mismatch", swap("fact", `"value":30`, `"value":"30"`), "$.payload.fact.value"},
		{"fact integer fraction", swap("fact", `"value":30`, `"value":30.5`), "$.payload.fact.value"},
		{"fact validity order", swap("fact", `"effective_from":null,"effective_until":null`, `"effective_from":"2026-12-02T00:00:00.000Z","effective_until":"2026-12-01T00:00:00.000Z"`), "$.payload.fact.validity.effective_until"},
		{"skill cap overlap", swap("skill", `"optional_capabilities":[]`, `"optional_capabilities":[]`), ""},
		{"tool shell mode", swap("tool_definition", `"mode":"external"`, `"mode":"shell"`), "$.payload.tool.execution.mode"},
		{"tool remote ref", swap("tool_definition", `"output_schema":{"type":"object"}`, `"output_schema":{"$ref":"https://evil.invalid/s.json"}`), "$.payload.tool.output_schema.$ref"},
		{"mcp embedded secret", swap("mcp_server", `"credential_ref:example.token"`, `"sk-live-123"`), "$.payload.mcp_server.environment.API_TOKEN"},
		{"mcp remote", swap("mcp_server", `"allow_remote":false`, `"allow_remote":true`), "$.payload.mcp_server.connection_policy.allow_remote"},
		{"mcp sse transport", swap("mcp_server", `"transport":"stdio"`, `"transport":"sse"`), "$.payload.mcp_server.transport"},
		{"workflow missing entry", swap("workflow", `"entry_step":"inspect"`, `"entry_step":"nope"`), "$.payload.workflow.entry_step"},
		{"workflow duplicate step", swap("workflow", `{"id":"validate"`, `{"id":"inspect"`), "$.payload.workflow.steps[1].id"},
		{"workflow unknown step type", swap("workflow", `"type":"validation"`, `"type":"exec"`), "$.payload.workflow.steps[1].type"},
		{"dynamic with members", swap("collection", `"members":[]`, `"members":[{"resource_id":"019b7d43-2a11-7b91-9b6a-1c6d4d5f8a21","required":true}]`), "$.payload.collection.members"},
		{"dynamic unknown type", swap("collection", `["standing_rule"]`, `["note"]`), "$.payload.collection.query.resource_types[0]"},
		{"dynamic sql", swap("collection", `"tags_all":["security"]`, `"sql":"select 1"`), "$.payload.collection.query.sql"},
		{"static with query", swap("collection", `"mode":"dynamic"`, `"mode":"static"`), "$.payload.collection.query"},
		{"document format", swap("document", `"markdown"`, `"html"`), "$.payload.document.format"},
		{"template undeclared", swap("template", `{{summary}}`, `{{other}}`), "$.payload.template.content"},
		{"template expression", swap("template", `{{summary}}`, `{{summary | exec}}`), "$.payload.template.content"},
		{"template unterminated", swap("template", `{{summary}}`, `{{summary`), "$.payload.template.content"},
		{"config violates schema", swap("configuration", `"timeout_seconds":30}`, `"timeout_seconds":301}`), "$.payload.configuration.values"},
		{"config undeclared value", swap("configuration", `"timeout_seconds":30}`, `"timeout_seconds":30,"debug":true}`), "$.payload.configuration.values.debug"},
		{"config unsupported keyword", swap("configuration", `"additionalProperties":false`, `"patternProperties":{}`), "$.payload.configuration.schema.patternProperties"},
	}
	for _, c := range cases {
		if c.name == "skill cap overlap" {
			c.doc = swap("skill", `"required_capabilities":[],"optional_capabilities":[]`, `"required_capabilities":["a"],"optional_capabilities":["a"]`)
			c.path = "$.payload.skill.host_requirements.optional_capabilities[0]"
		}
		mustInvalid(t, c.name, c.doc, c.path)
	}
}

func TestProfileRules(t *testing.T) {
	v := NewValidator(nil)
	rule := func(tier string) *Document {
		d, err := v.Parse(tree(t, docText("standing_rule", "R", strings.ReplaceAll(samplePayloads["standing_rule"], "%TIER%", tier), `[]`, `[]`)))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	p, w, err := BuildProfile(rule("1"), nil, "locally_trusted")
	if err != nil || p.Tier != 1 || p.EffectiveTier != 1 || len(w) != 0 || p.Priority != 100 {
		t.Fatalf("trusted tier 1: %+v %v %v", p, w, err)
	}
	p, w, err = BuildProfile(rule("1"), nil, "untrusted")
	if err != nil || p.Tier != 1 || p.EffectiveTier != 2 || len(w) != 1 || w[0].Code != "tier1_requires_local_trust" {
		t.Fatalf("untrusted content must not self-elevate: %+v %v %v", p, w, err)
	}
	if _, _, err := BuildProfile(rule("2"), tree(t, `{"tier":1}`), "locally_trusted"); err == nil {
		t.Fatal("standing rule profile must not be overridden")
	}
	p, _, err = BuildProfile(rule("2"), tree(t, `{"triggers":["Deploy to production"]}`), "locally_trusted")
	if err != nil || len(p.Triggers) != 1 {
		t.Fatalf("triggers allowed for rules: %+v %v", p, err)
	}
	fact, _ := v.Parse(tree(t, docText("fact", "F", sample("fact"), `[]`, `[]`)))
	p, _, err = BuildProfile(fact, nil, "locally_trusted")
	if err != nil || p.Tier != DefaultTier || p.Priority != DefaultPriority {
		t.Fatalf("default profile: %+v %v", p, err)
	}
	p, _, err = BuildProfile(fact, tree(t, `{"tier":1,"priority":900,"matching":`+ruleExpr+`}`), "locally_trusted")
	if err != nil || p.EffectiveTier != 1 || p.Priority != 900 {
		t.Fatalf("owner-set profile: %+v %v", p, err)
	}
	for _, bad := range []string{`{"tier":0}`, `{"priority":-1}`, `{"color":"red"}`, `{"triggers":["the of"]}`, `{"matching":{"language":"x"}}`} {
		if _, _, err := BuildProfile(fact, tree(t, bad), "locally_trusted"); err == nil {
			t.Errorf("profile %s should be rejected", bad)
		}
	}
	if got := Terms(fact, Profile{Triggers: []string{"Release Policies"}}); strings.Join(got, ",") != "f,concise,description,example,release,policy" {
		t.Fatalf("terms: %v", got)
	}
}

// TestLexicalProfile: the lexical retrieval field is validated strictly, kept
// in the profile, indexed for search and survives a package update (R-27).
func TestLexicalProfile(t *testing.T) {
	v := NewValidator(nil)
	fact, _ := v.Parse(tree(t, docText("fact", "F", sample("fact"), `[]`, `[]`)))
	good := `{"lexical":{"trigger_terms":["deploy"],"trigger_phrases":["release train"],
		"applicability":{"unless":["hotfix"]},
		"equivalence_candidates":[{"term":"ship","canonical_term":"deploy","relationship":"direct_equivalent"}]}}`
	p, _, err := BuildProfile(fact, tree(t, good), "locally_trusted")
	if err != nil || p.Lexical == nil || len(p.Lexical.TriggerTerms) != 1 || p.Lexical.Applicability.Unless[0] != "hotfix" {
		t.Fatalf("lexical profile: %+v %v", p, err)
	}
	for _, bad := range []string{
		`{"lexical":{}}`,
		`{"lexical":{"trigger_terms":["the"]}}`,
		`{"lexical":{"trigger_terms":["two words"]}}`,
		`{"lexical":{"trigger_terms":["deploy"],"color":"red"}}`,
		`{"lexical":{"trigger_terms":["deploy"],"equivalence_candidates":[{"term":"x","canonical_term":"other","relationship":"direct_equivalent"}]}}`,
		`{"lexical":"deploy"}`,
	} {
		if _, _, err := BuildProfile(fact, tree(t, bad), "locally_trusted"); err == nil {
			t.Errorf("lexical %s should be rejected", bad)
		}
	}
	if got := strings.Join(Terms(fact, p), ","); !strings.Contains(got, "deploy") || !strings.Contains(got, "release") || !strings.Contains(got, "train") {
		t.Fatalf("lexical terms not indexed: %s", got)
	}
	kept, err := keptRetrieval(&storage.Revision{RetrievalJSON: mustJSON(t, p)}, fact)
	if err != nil {
		t.Fatal(err)
	}
	again, _, err := BuildProfile(fact, kept, "locally_trusted")
	if err != nil || again.Lexical == nil || len(again.Lexical.EquivalenceCandidates) != 1 || again.Lexical.TriggerPhrases[0] != "release train" {
		t.Fatalf("lexical lost on package update: %+v %v", again, err)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTransitionTable(t *testing.T) {
	tt := Transitions()
	for _, st := range LifecycleStates {
		if _, ok := tt[st]; !ok {
			t.Errorf("state %s has no transitions", st)
		}
	}
	for from, m := range tt {
		for to, perm := range m {
			switch to {
			case "quarantined":
				if perm != "resource.quarantine" {
					t.Errorf("%s->quarantined must need resource.quarantine, got %s", from, perm)
				}
			case "deleted":
				if perm != "resource.delete" {
					t.Errorf("%s->deleted must need resource.delete, got %s", from, perm)
				}
			}
			if from == to {
				t.Errorf("self transition %s", from)
			}
		}
	}
	if TransitionPermission("quarantined", "active") != "" || TransitionPermission("deleted", "active") != "" || TransitionPermission("archived", "active") != "" {
		t.Fatal("quarantine release, restore and unarchive must not activate directly")
	}
	if TransitionPermission("quarantined", "inactive") != "resource.release_quarantine" || TransitionPermission("deleted", "inactive") != "resource.restore" {
		t.Fatal("release/restore permissions")
	}
}
