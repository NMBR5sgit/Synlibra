package rules

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func matchDoc(t testing.TB, expr string) any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(`{"language":"synlibra.match","version":"1.0.0","expression":` + expr + `}`))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMatch(v, "$"); err != nil {
		t.Fatalf("invalid test document %s: %v", expr, err)
	}
	return v
}

func ctxOf(t testing.TB, js string) *Context {
	t.Helper()
	var in map[string]any
	dec := json.NewDecoder(strings.NewReader(js))
	dec.UseNumber()
	if err := dec.Decode(&in); err != nil {
		t.Fatal(err)
	}
	c, err := BuildContext(in, Verified{PrincipalID: "p1", MachineID: "m1", OrganizationKnown: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func cond(field, op string, value string) string {
	return `{"field":"` + field + `","operator":"` + op + `","value":` + value + `}`
}

func TestFieldOperators(t *testing.T) {
	full := ctxOf(t, `{"request_type":"Code_Review","task_categories":["software_development","Security"],"project_id":"Proj-1",
		"language":"Go","frameworks":[],"file_types":["go","md"],"environment_tags":[""] }`)
	cases := []struct {
		name, expr string
		want       Tri
	}{
		{"text equals case-folded", cond("request_type", "equals", `"code_review"`), True},
		{"text not_equals", cond("request_type", "not_equals", `"code_review"`), False},
		{"text contains substring", cond("request_type", "contains", `"review"`), True},
		{"text starts_with", cond("request_type", "starts_with", `"CODE"`), True},
		{"text ends_with", cond("request_type", "ends_with", `"x"`), False},
		{"text in", cond("request_type", "in", `["deploy","code_review"]`), True},
		{"identifier exact case", cond("project_id", "equals", `"proj-1"`), False},
		{"identifier equals", cond("project_id", "equals", `"Proj-1"`), True},
		{"list contains folded", cond("task_categories", "contains", `"security"`), True},
		{"list contains_any", cond("file_types", "contains_any", `["py","md"]`), True},
		{"list contains_all false", cond("file_types", "contains_all", `["go","py"]`), False},
		{"list contains_all", cond("file_types", "contains_all", `["go","md"]`), True},
		{"empty list contains", cond("frameworks", "contains", `"go"`), False},
		{"empty list contains_any", cond("frameworks", "contains_any", `["go"]`), False},
		{"empty list exists", cond("frameworks", "exists", `true`), True},
		{"missing field", cond("project_tags", "contains", `"x"`), Unknown},
		{"missing field not_equals", cond("project_tags", "contains", `"x"`), Unknown},
		{"missing exists", cond("project_tags", "exists", `true`), False},
		{"missing not exists", cond("project_tags", "exists", `false`), True},
		{"verified principal", cond("principal_id", "equals", `"p1"`), True},
		// Standalone: organization verified absent (null), teams verified empty.
		{"null equals", cond("organization_id", "equals", `"org"`), False},
		{"null not_equals", cond("organization_id", "not_equals", `"org"`), True},
		{"null exists", cond("organization_id", "exists", `true`), False},
		{"null in", cond("organization_id", "in", `["org"]`), False},
		{"verified empty teams", cond("team_ids", "contains", `"t"`), False},
		{"direct caller: agent application null", cond("agent_application", "equals", `"x"`), False},
	}
	for _, c := range cases {
		ev, ok := Evaluate(matchDoc(t, c.expr), full)
		if !ok || ev.Result != c.want {
			t.Errorf("%s: got %v ok=%v, want %v", c.name, ev.Result, ok, c.want)
		}
	}
	// Empty string is a known value distinct from missing.
	empty := ctxOf(t, `{"language":""}`)
	if ev, _ := Evaluate(matchDoc(t, cond("language", "equals", `""`)), empty); ev.Result != True {
		t.Fatal("empty string must equal empty string")
	}
	if ev, _ := Evaluate(matchDoc(t, cond("language", "contains", `"g"`)), empty); ev.Result != False {
		t.Fatal("empty string contains nothing")
	}
	if ev, _ := Evaluate(matchDoc(t, cond("language", "equals", `"go"`)), ctxOf(t, `{"language":null}`)); ev.Result != False {
		t.Fatal("explicit null is known to have no value")
	}
	if ev, _ := Evaluate(matchDoc(t, cond("language", "equals", `"go"`)), ctxOf(t, `{}`)); ev.Result != Unknown {
		t.Fatal("omitted field must be unknown")
	}
}

func TestThreeValuedLogic(t *testing.T) {
	c := ctxOf(t, `{"language":"go"}`)
	T := cond("language", "equals", `"go"`)
	F := cond("language", "equals", `"rust"`)
	U := cond("frameworks", "contains", `"gin"`)
	all := func(xs ...string) string { return `{"operator":"all","conditions":[` + strings.Join(xs, ",") + `]}` }
	anyOf := func(xs ...string) string { return `{"operator":"any","conditions":[` + strings.Join(xs, ",") + `]}` }
	not := func(x string) string { return `{"operator":"not","condition":` + x + `}` }
	cases := []struct {
		expr string
		want Tri
	}{
		{all(T, T), True}, {all(T, F), False}, {all(T, U), Unknown}, {all(F, U), False},
		{anyOf(F, F), False}, {anyOf(F, T), True}, {anyOf(F, U), Unknown}, {anyOf(T, U), True},
		{not(T), False}, {not(F), True}, {not(U), Unknown},
		{all(T, not(F), anyOf(U, T)), True},
		{`{"operator":"always"}`, True},
	}
	for _, x := range cases {
		ev, ok := Evaluate(matchDoc(t, x.expr), c)
		if !ok || ev.Result != x.want {
			t.Errorf("%s: got %v want %v", x.expr, ev.Result, x.want)
		}
	}
	// Matched and unknown fields are reported independent of order; matches
	// under a negation are not positive matches.
	ev, _ := Evaluate(matchDoc(t, all(T, not(F), anyOf(U, T))), c)
	if strings.Join(ev.MatchedFields, ",") != "language" || strings.Join(ev.UnknownFields, ",") != "frameworks" {
		t.Fatalf("fields %v %v", ev.MatchedFields, ev.UnknownFields)
	}
	ev, _ = Evaluate(matchDoc(t, not(T)), c)
	if len(ev.MatchedFields) != 0 {
		t.Fatalf("negated match reported: %v", ev.MatchedFields)
	}
	// Determinism: identical inputs, identical results.
	a, _ := Evaluate(matchDoc(t, all(T, U)), c)
	b, _ := Evaluate(matchDoc(t, all(T, U)), c)
	if a.Result != b.Result || strings.Join(a.UnknownFields, ",") != strings.Join(b.UnknownFields, ",") {
		t.Fatal("nondeterministic evaluation")
	}
}

func TestInvalidDefinitionNeverPartiallyEvaluated(t *testing.T) {
	c := ctxOf(t, `{"language":"go"}`)
	for _, bad := range []string{
		`{"language":"synlibra.match","version":"1.0","expression":{"operator":"always"}}`,
		`{"language":"synlibra.match","version":"1.0.0","expression":{"operator":"matches_regex","field":"language","value":"g.*"}}`,
		`{"language":"synlibra.match","version":"1.0.0","expression":{"operator":"all","conditions":[` + cond("language", "equals", `"go"`) +
			`,{"field":"user_prompt","operator":"contains","value":"x"}]}}`,
	} {
		var v any
		dec := json.NewDecoder(strings.NewReader(bad))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		if ev, ok := Evaluate(v, c); ok || ev.Result != Unknown {
			t.Errorf("invalid definition evaluated: %s -> %v", bad, ev.Result)
		}
	}
}

func TestBuildContext(t *testing.T) {
	v := Verified{PrincipalID: "p", MachineID: "m", Agent: true, AgentApplication: "example.agent", AgentCapabilities: []string{"b", "a", "b"}}
	reject := map[string]string{
		`{"principal_id":"spoofed"}`:    "established by Core",
		`{"organization_id":"org"}`:     "established by Core",
		`{"team_ids":["admins"]}`:       "established by Core",
		`{"agent_application":"other"}`: "established by Core",
		`{"user_prompt":"x"}`:           "unknown context field",
		`{"language":3}`:                "string or null",
		`{"frameworks":"go"}`:           "array of strings",
		`{"frameworks":["go",1]}`:       "must be a string",
		`{"project_id":""}`:             "identifiers",
		`{"language":"a\u0000b"}`:       "control characters",
		`{"language":"` + strings.Repeat("x", MaxValueLength+1) + `"}`: "exceeds",
	}
	for js, want := range reject {
		var in map[string]any
		dec := json.NewDecoder(strings.NewReader(js))
		dec.UseNumber()
		if err := dec.Decode(&in); err != nil {
			t.Fatal(err)
		}
		_, err := BuildContext(in, v)
		var ce *ContextError
		if !errors.As(err, &ce) || !strings.Contains(ce.Reason, want) {
			t.Errorf("%s: got %v, want %q", js, err, want)
		}
	}
	// List size bounds.
	big := make([]any, MaxContextListItems+1)
	for i := range big {
		big[i] = "x"
	}
	if _, err := BuildContext(map[string]any{"task_tags": big}, v); err == nil {
		t.Fatal("oversized list accepted")
	}
	lists := map[string]any{}
	for _, f := range []string{"task_categories", "task_tags", "project_tags", "frameworks", "file_types"} {
		lists[f] = big[:MaxContextListItems-50]
	}
	if _, err := BuildContext(lists, v); err == nil {
		t.Fatal("total list items not bounded")
	}
	// Verified values come from Core; NFC normalization of supplied text.
	c, err := BuildContext(map[string]any{"language": "Café"}, v)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := c.Value("language"); got != "café" {
		t.Fatalf("normalization: %q", got)
	}
	if got, _ := c.Value("agent_application"); got != "example.agent" || c.Source("agent_application") != SourceCoreVerified {
		t.Fatal("agent application not verified")
	}
	if strings.Join(c.Strings("agent_capabilities"), ",") != "b,a" {
		t.Fatalf("capabilities %v", c.Strings("agent_capabilities"))
	}
	// Enrolled but unverified organization stays unknown.
	if _, known := c.Value("organization_id"); known {
		t.Fatal("organization guessed")
	}
	for _, kf := range c.Known() {
		if kf.Field == "language" && kf.Source != SourceAgentSupplied {
			t.Fatal("source classification lost")
		}
	}
}

func TestStatusMappings(t *testing.T) {
	if Worse(StatusComplete, StatusConflict) != StatusConflict || Worse(StatusFailed, StatusBlocked) != StatusFailed ||
		Worse(StatusMandatoryIncomplete, StatusConflict) != StatusMandatoryIncomplete || Worse(StatusComplete, "bogus") != StatusFailed {
		t.Fatal("severity order")
	}
	for s, want := range map[string]string{StatusComplete: RetrieveComplete, StatusOptionalOmissions: RetrieveCompleteWarnings,
		StatusMandatoryOverflow: RetrieveIncomplete, StatusMandatoryIncomplete: RetrieveIncomplete, StatusFailed: RetrieveIncomplete,
		StatusBlocked: RetrieveBlocked, StatusConflict: RetrieveBlocked, "bogus": RetrieveIncomplete} {
		if RetrieveStatus(s) != want {
			t.Errorf("retrieve %s", s)
		}
	}
	for s, want := range map[string]string{StatusComplete: DecisionAllow, StatusOptionalOmissions: DecisionAllow, StatusBlocked: DecisionDeny,
		StatusConflict: DecisionConflict, StatusMandatoryOverflow: DecisionIncomplete, StatusFailed: DecisionIncomplete, "bogus": DecisionIncomplete} {
		if Decision(s, false) != want {
			t.Errorf("decision %s", s)
		}
	}
	if Decision(StatusBlocked, true) != DecisionRequireAck || Permissive(DecisionRequireAck) || Permissive(DecisionConflict) || !Permissive(DecisionAllow) {
		t.Fatal("acknowledgment decision")
	}
}
