package evaluation

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/rules"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Engine tests run against a real SQLite database, the real resource service
// and the real authorization engine (no mocks).

var ctx = context.Background()

type env struct {
	t                   testing.TB
	path                string
	db                  *storage.DB
	clk                 *clock.Fake
	res                 *resources.Service
	eng                 *Engine
	sys, owner, machine string
}

func newEnv(t testing.TB) *env {
	t.Helper()
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	p := filepath.Join(dir, "core.db")
	db, err := storage.Open(ctx, p, storage.Options{Create: true, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e := &env{t: t, path: p, db: db, clk: clk, sys: ids.New(), owner: ids.New(), machine: ids.New()}
	e.tx(func(tx *storage.Tx) error {
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: e.sys, Type: "system", DisplayName: "core", Source: "system", Status: "active"}); err != nil {
			return err
		}
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: e.owner, Type: "local_user", DisplayName: "owner", Source: "local", Status: "active"}); err != nil {
			return err
		}
		if err := tx.InsertMachine(ctx, &storage.Machine{ID: e.machine, Fingerprint: ids.New(), Status: "active"}); err != nil {
			return err
		}
		if err := tx.SetSetting(ctx, storage.SettingAuthzGeneration, int64(1), nil); err != nil {
			return err
		}
		_, err := authorization.EnsureOwnerAuthority(ctx, tx, e.owner, e.sys)
		return err
	})
	az := authorization.New(authorization.Options{Clock: clk, SystemPrincipalID: e.sys, LocalMachineID: e.machine})
	e.res = resources.NewService(az, func() []string { return []string{"resource.read", "resource.lifecycle"} })
	e.eng = New(db, e.res, az)
	return e
}

func (e *env) tx(fn func(tx *storage.Tx) error) {
	e.t.Helper()
	if err := e.db.WithTx(ctx, fn); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) caller(p string) resources.Caller {
	return resources.Caller{Subject: authorization.Subject{PrincipalID: p, MachineID: e.machine}, CorrelationID: ids.New()}
}

func (e *env) own() resources.Caller { return e.caller(e.owner) }

func (e *env) grant(holder, perm, user string) {
	e.tx(func(tx *storage.Tx) error {
		by := e.owner
		g := &storage.Grant{ID: ids.New(), PrincipalID: holder, Permission: perm, ScopeType: authorization.ScopeUser, ScopeID: &user, GrantSource: "local", GrantedBy: &by}
		if err := tx.InsertGrant(ctx, g); err != nil {
			return err
		}
		gen, _, err := tx.Generations(ctx)
		if err != nil {
			return err
		}
		return tx.SetSetting(ctx, storage.SettingAuthzGeneration, gen+1, nil)
	})
}

func (e *env) user(perms ...string) resources.Caller {
	id := ids.New()
	e.tx(func(tx *storage.Tx) error {
		return tx.InsertPrincipal(ctx, &storage.Principal{ID: id, Type: "local_user", DisplayName: "u", Source: "local", Status: "active"})
	})
	for _, p := range perms {
		e.grant(id, p, id)
	}
	return e.caller(id)
}

func (e *env) agent(user string, level int, perms ...string) resources.Caller {
	p, inst := ids.New(), ids.New()
	e.tx(func(tx *storage.Tx) error {
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: p, Type: "agent", DisplayName: "a", Source: "local", Status: "active"}); err != nil {
			return err
		}
		return tx.InsertAgentInstance(ctx, &storage.AgentInstance{ID: inst, PrincipalID: p, UserPrincipalID: user, MachineID: e.machine,
			AgentType: "test.agent", AgentName: "agent", AdapterVersion: "1.0.0", CoreAPIVersion: "1.0", CapabilityLevel: level, Status: "active"})
	})
	for _, perm := range perms {
		e.grant(p, perm, user)
	}
	return resources.Caller{Subject: authorization.Subject{PrincipalID: p, AgentInstanceID: inst, MachineID: e.machine}}
}

func decode(t testing.TB, s string) any {
	t.Helper()
	v, err := canonjson.Decode([]byte(s), 0)
	if err != nil {
		t.Fatalf("decode: %v\n%s", err, s)
	}
	return v
}

func docText(typ, name, payload, deps string) string {
	return `{"format":"synlibra.resource","format_version":"1.0.0","resource":{"type":"` + typ + `","name":"` + name + `",
		"description":"A concise description.","version":"1.0.0","publisher":{"id":"example.publisher","name":"Example Publisher"},
		"tags":["example"],"license":{"spdx":"MIT","url":null},
		"compatibility":{"minimum_core_version":"1.0.0","maximum_core_version":null,"required_features":["resource.revisions"]}},
		"dependencies":` + deps + `,"attachments":[],"payload":` + payload + `}`
}

const always = `{"operator":"always"}`

func match(expr string) string {
	return `{"language":"synlibra.match","version":"1.0.0","expression":` + expr + `}`
}

func cond(field, op, value string) string {
	return `{"field":"` + field + `","operator":"` + op + `","value":` + value + `}`
}

// ruleDoc is a standing rule; unknown is the declared unknown-context
// behavior ("" = none declared).
func ruleDoc(name string, tier, priority int, expr, unknown, deps string) string {
	b := `"enforcement":"mandatory","conflict_handling":"surface_conflict"`
	if unknown != "" {
		b += `,"unknown_context":"` + unknown + `"`
	}
	return docText("standing_rule", name, `{"rule":{"rule_id":"test.`+strings.ToLower(strings.ReplaceAll(name, " ", "_"))+`","instruction":"Follow `+name+`.",
		"priority":`+itoa(priority)+`,"tier":`+itoa(tier)+`,"matching":`+match(expr)+`,"behavior":{`+b+`}}}`, deps)
}

func factDoc(name, validity, deps string) string {
	if validity == "" {
		validity = `{"effective_from":null,"effective_until":null}`
	}
	return docText("fact", name, `{"fact":{"fact_id":"test.fact","value":30,"value_type":"integer","unit":"seconds",
		"description":"`+name+` value.","validity":`+validity+`}}`, deps)
}

func dep(id string, required bool) string {
	r := "false"
	if required {
		r = "true"
	}
	return `[{"resource_id":"` + id + `","version_constraint":"^1.0.0","required":` + r + `,"pinned_revision_id":null}]`
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

// create makes an active resource; retrieval is a JSON profile or "".
func (e *env) create(c resources.Caller, doc, retrieval string) *resources.MutationResult {
	e.t.Helper()
	in := resources.CreateInput{Document: decode(e.t, doc), ExpectedScope: "personal", ChangeReason: "test", InitialState: "active"}
	if retrieval != "" {
		in.Retrieval = decode(e.t, retrieval)
	}
	var r *resources.MutationResult
	e.tx(func(tx *storage.Tx) error {
		var err error
		r, err = e.res.Create(ctx, tx, c, in)
		return err
	})
	return r
}

func (e *env) setTrust(id, trust string) {
	e.tx(func(tx *storage.Tx) error { return tx.SetTrustLevel(ctx, id, trust, e.sys) })
}

func (e *env) setState(id, state string) {
	e.tx(func(tx *storage.Tx) error { return tx.SetLifecycleState(ctx, id, state, nil, e.sys) })
}

func (e *env) eval(c resources.Caller, req Request) *Result {
	e.t.Helper()
	r, err := e.eng.Evaluate(ctx, c, req)
	if err != nil {
		e.t.Fatalf("evaluate: %v", err)
	}
	return r
}

func reqCtx(t testing.TB, js string) map[string]any {
	t.Helper()
	m, _ := decode(t, js).(map[string]any)
	return m
}

func ids_(refs []Ref) string {
	var s []string
	for _, r := range refs {
		s = append(s, r.ResourceID)
	}
	return strings.Join(s, ",")
}

func hasError(r *Result, code, id string) bool {
	for _, x := range r.Errors {
		if x.Code == code && (id == "" || x.ResourceID == id) {
			return true
		}
	}
	return false
}

func omission(r *Result, id string) string {
	for _, o := range r.Omissions {
		if o.ResourceID == id {
			return o.Reason
		}
	}
	return ""
}

func TestTier1Selection(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	a := e.create(own, ruleDoc("Always", 1, 100, always, "", `[]`), "")
	goRule := e.create(own, ruleDoc("Go only", 1, 100, cond("language", "equals", `"go"`), "", `[]`), "")
	if a.EffectiveTier != 1 || goRule.EffectiveTier != 1 {
		t.Fatalf("tiers %d %d", a.EffectiveTier, goRule.EffectiveTier)
	}
	r := e.eval(own, Request{Context: reqCtx(t, `{"language":"go"}`)})
	if r.Status != rules.StatusComplete || !r.MandatoryComplete || r.MandatoryEvaluated != 2 || len(r.MandatoryResources) != 2 {
		t.Fatalf("go: %+v", r)
	}
	r = e.eval(own, Request{Context: reqCtx(t, `{"language":"rust"}`)})
	if r.Status != rules.StatusComplete || ids_(r.MandatoryResources) != a.ResourceID {
		t.Fatalf("rust: %s %s", r.Status, ids_(r.MandatoryResources))
	}
	// Unknown with no declared behavior: never silently dropped.
	r = e.eval(own, Request{})
	if r.Status != rules.StatusMandatoryIncomplete || r.MandatoryComplete || !hasError(r, ErrMandatoryUnknown, goRule.ResourceID) {
		t.Fatalf("unknown: %+v", r.Errors)
	}
	if rules.Decision(r.Status, r.AckBlocked()) == rules.DecisionAllow {
		t.Fatal("unknown mandatory applicability allowed")
	}
	// A mandatory rule is never ranked away or limited by max_results/types.
	r = e.eval(own, Request{Context: reqCtx(t, `{"language":"go"}`), MaxResults: 1, ResourceTypes: []string{"fact"}})
	if len(r.MandatoryResources) != 2 {
		t.Fatal("mandatory set filtered")
	}
}

func TestTier1UnknownBehaviors(t *testing.T) {
	expr := cond("project_id", "equals", `"p"`)
	for _, c := range []struct {
		behavior, status, code string
		included               bool
	}{
		{"apply", rules.StatusComplete, "", true},
		{"require_clarification", rules.StatusMandatoryIncomplete, ErrClarification, false},
		{"fail", rules.StatusFailed, ErrUnknownFailure, false},
	} {
		e := newEnv(t)
		x := e.create(e.own(), ruleDoc("R", 1, 1, expr, c.behavior, `[]`), "")
		r := e.eval(e.own(), Request{})
		if r.Status != c.status || (len(r.MandatoryResources) == 1) != c.included || (c.code != "" && !hasError(r, c.code, x.ResourceID)) {
			t.Errorf("%s: %s %+v", c.behavior, r.Status, r.Errors)
		}
		if c.included && r.MandatoryResources[0].Reason != ReasonUnknownApplied {
			t.Errorf("reason %s", r.MandatoryResources[0].Reason)
		}
		if c.code != "" && strings.Join(r.Errors[0].Fields, ",") != "project_id" {
			t.Errorf("unknown fields %v", r.Errors[0].Fields)
		}
		// Supplying the field resolves it.
		if r := e.eval(e.own(), Request{Context: reqCtx(t, `{"project_id":"q"}`)}); r.Status != rules.StatusComplete {
			t.Errorf("%s with context: %s", c.behavior, r.Status)
		}
	}
}

func TestTier2SelectionAndOrder(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	ret := func(prio int, expr string) string {
		return `{"tier":2,"priority":` + itoa(prio) + `,"matching":` + match(expr) + `}`
	}
	lang := e.create(own, factDoc("Lang", "", `[]`), ret(900, cond("language", "equals", `"go"`)))
	proj := e.create(own, factDoc("Proj", "", `[]`), ret(1, cond("project_id", "equals", `"P"`)))
	task := e.create(own, factDoc("Task", "", `[]`), ret(5, cond("task_categories", "contains", `"security"`)))
	hi := e.create(own, factDoc("Hi", "", `[]`), ret(800, cond("language", "equals", `"go"`)))
	miss := e.create(own, factDoc("Miss", "", `[]`), ret(1, cond("language", "equals", `"rust"`)))
	unk := e.create(own, factDoc("Unk", "", `[]`), ret(1, cond("frameworks", "contains", `"gin"`)))
	trig := e.create(own, factDoc("Trig", "", `[]`), `{"tier":2,"triggers":["deploy pipeline"]}`)
	plain := e.create(own, factDoc("Plain", "", `[]`), "")

	r := e.eval(own, Request{Context: reqCtx(t, `{"language":"go","project_id":"P","task_categories":["Security"]}`)})
	want := strings.Join([]string{proj.ResourceID, task.ResourceID, lang.ResourceID, hi.ResourceID}, ",")
	if got := ids_(r.ConditionalResources); got != want {
		t.Fatalf("order\n got %s\nwant %s", got, want)
	}
	if omission(r, unk.ResourceID) != OmitUnknownContext || omission(r, miss.ResourceID) != "" || omission(r, trig.ResourceID) != "" {
		t.Fatalf("omissions %+v", r.Omissions)
	}
	if r.Status != rules.StatusComplete || r.ConditionalResources[0].MatchedFields[0] != "project_id" {
		t.Fatalf("status %s", r.Status)
	}
	// Triggers need every term in the query; plain resources need an explicit request.
	r = e.eval(own, Request{Query: "please fix the Deploy Pipeline now"})
	if ids_(r.ConditionalResources) != trig.ResourceID {
		t.Fatalf("trigger: %s", ids_(r.ConditionalResources))
	}
	if r = e.eval(own, Request{Query: "deploy"}); len(r.ConditionalResources) != 0 {
		t.Fatal("partial trigger matched")
	}
	// Explicit IDs come first in request order; unreadable or absent IDs are
	// reported identically; exclusions win.
	ghost := ids.New()
	r = e.eval(own, Request{Context: reqCtx(t, `{"language":"go","explicit_resource_ids":["`+plain.ResourceID+`","`+ghost+`","`+miss.ResourceID+`"],
		"exclusions":["`+hi.ResourceID+`"]}`)})
	if got := ids_(r.ConditionalResources); got != plain.ResourceID+","+miss.ResourceID+","+lang.ResourceID {
		t.Fatalf("explicit: %s", got)
	}
	if omission(r, ghost) != OmitUnavailable || omission(r, hi.ResourceID) != OmitExcluded {
		t.Fatalf("omissions %+v", r.Omissions)
	}
	// Type filter and result limit.
	r = e.eval(own, Request{Context: reqCtx(t, `{"language":"go"}`), MaxResults: 1})
	if ids_(r.ConditionalResources) != lang.ResourceID || omission(r, hi.ResourceID) != OmitResultLimit || r.Status != rules.StatusOptionalOmissions {
		t.Fatalf("limit: %s %+v %s", ids_(r.ConditionalResources), r.Omissions, r.Status)
	}
	if rules.RetrieveStatus(r.Status) != rules.RetrieveCompleteWarnings || !rules.Permissive(rules.Decision(r.Status, false)) {
		t.Fatal("optional omissions are permissive with warnings")
	}
	if r = e.eval(own, Request{Context: reqCtx(t, `{"language":"go"}`), ResourceTypes: []string{"skill"}}); len(r.ConditionalResources) != 0 {
		t.Fatal("type filter ignored")
	}
}

// TestNoDefaultTier2Cap: Tier 2 is chosen by each rule's own match conditions,
// so by default every match is returned (R-27); only an explicit max_results
// caps the set. Non-matching rules never appear.
func TestNoDefaultTier2Cap(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	const n = 130
	ret := func(lang string) string {
		return `{"tier":2,"priority":10,"matching":` + match(cond("language", "equals", `"`+lang+`"`)) + `}`
	}
	for i := 0; i < n; i++ {
		e.create(own, factDoc("Go "+itoa(i), "", `[]`), ret("go"))
	}
	miss := e.create(own, factDoc("Rust", "", `[]`), ret("rust"))
	r := e.eval(own, Request{Context: reqCtx(t, `{"language":"go"}`)})
	if len(r.ConditionalResources) != n || omission(r, miss.ResourceID) != "" || r.Status != rules.StatusComplete {
		t.Fatalf("default delivered %d of %d (%s)", len(r.ConditionalResources), n, r.Status)
	}
	r = e.eval(own, Request{Context: reqCtx(t, `{"language":"go"}`), MaxResults: 100})
	if len(r.ConditionalResources) != 100 {
		t.Fatalf("explicit cap ignored: %d", len(r.ConditionalResources))
	}
}

// TestLexicalTier2Matching: query text is matched by the Standing Rules
// Database engine (R-27). Rules fire on their own words and configured
// equivalents only, never on negated mentions, partial words or other clauses.
func TestLexicalTier2Matching(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	lex := func(name, spec string) string {
		return e.create(own, factDoc(name, "", `[]`), `{"tier":2,"lexical":`+spec+`}`).ResourceID
	}
	deploy := lex("Deploy", `{"trigger_terms":["deploy"],"applicability":{"unless":["hotfix"]}}`)
	repo := lex("Repo", `{"trigger_terms":["repository"]}`)
	train := lex("Train", `{"trigger_phrases":["release train"]}`)
	custom := lex("Custom", `{"trigger_terms":["deploy"],"equivalence_candidates":[{"term":"ship","canonical_term":"deploy","relationship":"direct_equivalent"}],"applicability":{"all_of":["production"]}}`)
	plain := e.create(own, factDoc("Plain", "", `[]`), `{"tier":2,"triggers":["deploy pipeline"]}`).ResourceID

	got := func(query string) map[string]bool {
		r := e.eval(own, Request{Query: query})
		m := map[string]bool{}
		for _, c := range r.ConditionalResources {
			m[c.ResourceID] = true
		}
		return m
	}
	check := func(query string, want ...string) {
		t.Helper()
		g := got(query)
		w := map[string]bool{}
		for _, id := range want {
			w[id] = true
		}
		if len(g) != len(w) {
			t.Errorf("%q: got %d resources, want %d", query, len(g), len(w))
		}
		for id := range w {
			if !g[id] {
				t.Errorf("%q: missing %s", query, id)
			}
		}
	}
	check("please deploy the service", deploy)
	check("deploys are queued", deploy)
	check("open the repo and clone it", repo) // configured abbreviation
	check("do not deploy anything")           // negated mention never triggers
	check("deploy a hotfix")                  // unless
	check("redeploy deployer")                // no partial words
	check("on the release train today", train)
	check("train the release")              // adjacency and order matter
	check("ship to production now", custom) // rule-scoped candidate + all_of
	check("ship to staging")                // all_of unmet
	check("fix the deploy pipeline", deploy, plain)
	check("deploy. pipeline broke", deploy) // phrase must stay inside a clause
	check("")
}

func TestContextRequestRejections(t *testing.T) {
	e := newEnv(t)
	for _, js := range []string{`{"principal_id":"x"}`, `{"team_ids":["admins"]}`, `{"user_prompt":"x"}`, `{"explicit_resource_ids":["not-a-uuid"]}`} {
		_, err := e.eng.Evaluate(ctx, e.own(), Request{Context: reqCtx(t, js)})
		if errs.CodeOf(err) != errs.APIInvalidRequest {
			t.Errorf("%s: %v", js, err)
		}
	}
	if _, err := e.eng.Evaluate(ctx, e.own(), Request{MaxResults: 5000}); errs.CodeOf(err) != errs.APIInvalidRequest {
		t.Error("max_results bound")
	}
	if _, err := e.eng.Evaluate(ctx, e.own(), Request{ResourceTypes: []string{"note"}}); errs.CodeOf(err) != errs.APIInvalidRequest {
		t.Error("unknown type accepted")
	}
	// Direct human caller: verified agent fields are null/empty, never guessed.
	r := e.eval(e.own(), Request{})
	for _, kf := range r.Context {
		if kf.Field == "principal_id" && kf.Source != rules.SourceCoreVerified {
			t.Fatal("principal not verified")
		}
	}
}

func TestAuthorizationFiltersCandidates(t *testing.T) {
	e := newEnv(t)
	x := e.create(e.own(), ruleDoc("Owner rule", 1, 1, always, "", `[]`), "")
	f := e.create(e.own(), factDoc("Owner fact", "", `[]`), "")
	u := e.user("resource.list", "resource.read")
	r := e.eval(u, Request{Context: reqCtx(t, `{"explicit_resource_ids":["`+f.ResourceID+`"]}`)})
	if len(r.MandatoryResources) != 0 || r.MandatoryEvaluated != 0 || omission(r, f.ResourceID) != OmitUnavailable {
		t.Fatalf("other user's resources visible: %+v", r)
	}
	for _, o := range r.Omissions {
		if o.ResourceID == x.ResourceID {
			t.Fatal("unreadable resource named")
		}
	}
	// No discovery permission: an error, never an empty success.
	none := e.user()
	if _, err := e.eng.Evaluate(ctx, none, Request{}); errs.CodeOf(err) != errs.PermissionDenied {
		t.Fatalf("no permission: %v", err)
	}
}

func TestDependencies(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	d1 := e.create(own, factDoc("D1", "", `[]`), "")
	d2 := e.create(own, factDoc("D2", "", dep(d1.ResourceID, true)), "")
	rule := e.create(own, ruleDoc("With deps", 1, 1, always, "", dep(d2.ResourceID, true)), "")
	r := e.eval(own, Request{IncludeContent: true})
	if r.Status != rules.StatusComplete || len(r.Dependencies) != 2 || r.Dependencies[0].ResourceID != d1.ResourceID ||
		r.Dependencies[1].ResourceID != d2.ResourceID || r.Dependencies[0].RequiredBy[0] != rule.ResourceID {
		t.Fatalf("closure: %s %+v", r.Status, r.Dependencies)
	}
	if r.Dependencies[0].DeliveryStatus != DeliveryIncluded || len(r.Dependencies[0].Content) == 0 || r.Dependencies[0].Authority != AuthorityLocalUser {
		t.Fatal("dependency delivery")
	}
	if want := r.MandatoryResources[0].ContentSize + r.Dependencies[0].ContentSize + r.Dependencies[1].ContentSize; r.Delivery.MandatoryBytes != want {
		t.Fatalf("mandatory bytes %d want %d", r.Delivery.MandatoryBytes, want)
	}
	// Tier 2 resource with the same chain.
	t2 := e.create(own, factDoc("T2", "", dep(d2.ResourceID, true)), "")
	r = e.eval(own, Request{Context: reqCtx(t, `{"explicit_resource_ids":["`+t2.ResourceID+`"]}`)})
	if ids_(r.ConditionalResources) != t2.ResourceID || len(r.Dependencies) != 2 {
		t.Fatalf("tier 2 deps without include: %+v", r.Dependencies)
	}
	// A transitively quarantined dependency: the mandatory rule is
	// undeliverable, the Tier 2 resource is omitted.
	e.setState(d1.ResourceID, "quarantined")
	r = e.eval(own, Request{Context: reqCtx(t, `{"explicit_resource_ids":["`+t2.ResourceID+`"]}`), IncludeDependencies: true})
	if r.Status != rules.StatusMandatoryIncomplete || !hasError(r, ErrMandatoryDependency, rule.ResourceID) {
		t.Fatalf("mandatory dependency: %s %+v", r.Status, r.Errors)
	}
	if r.MandatoryResources[0].DeliveryStatus != DeliveryUndelivered || omission(r, t2.ResourceID) != OmitDependency || len(r.Dependencies) != 0 {
		t.Fatalf("delivery %+v %+v", r.MandatoryResources, r.Omissions)
	}
	// A missing optional dependency is only reported.
	e.setState(d1.ResourceID, "active")
	o := e.create(own, factDoc("Opt", "", dep(ids.New(), false)), "")
	r = e.eval(own, Request{Context: reqCtx(t, `{"explicit_resource_ids":["`+o.ResourceID+`"]}`), IncludeDependencies: true})
	if ids_(r.ConditionalResources) != o.ResourceID || r.Status != rules.StatusOptionalOmissions {
		t.Fatalf("optional: %s %+v", r.Status, r.Omissions)
	}
}

func TestDependencyLimits(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	// Cycles are rejected at write time by the resource service; the
	// evaluation walker still bounds depth and node count.
	a := e.create(own, factDoc("A", "", `[]`), "")
	b := e.create(own, factDoc("B", "", dep(a.ResourceID, true)), "")
	c := e.create(own, factDoc("C", "", dep(b.ResourceID, true)), "")
	req := Request{Context: reqCtx(t, `{"explicit_resource_ids":["`+c.ResourceID+`"]}`), IncludeDependencies: true}
	if r := e.eval(own, req); ids_(r.ConditionalResources) != c.ResourceID || len(r.Dependencies) != 2 {
		t.Fatalf("baseline %+v", r.Dependencies)
	}
	e.eng.Limits.MaxDependencyDepth = 0
	if r := e.eval(own, req); omission(r, c.ResourceID) != OmitDependency {
		t.Fatalf("depth: %+v", r.Omissions)
	}
	e.eng.Limits.MaxDependencyDepth, e.eng.Limits.MaxDependencyNodes = 32, 1
	if r := e.eval(own, req); omission(r, c.ResourceID) != OmitDependency {
		t.Fatalf("nodes: %+v", r.Omissions)
	}
	// A mandatory rule over the limit is incomplete, not silently partial.
	m := e.create(own, ruleDoc("M", 1, 1, always, "", dep(c.ResourceID, true)), "")
	if r := e.eval(own, Request{}); r.Status != rules.StatusMandatoryIncomplete || !hasError(r, ErrDependencyLimit, m.ResourceID) {
		t.Fatalf("mandatory limit: %s %+v", r.Status, r.Errors)
	}
}
func TestIntegrityFailure(t *testing.T) {
	e := newEnv(t)
	x := e.create(e.own(), ruleDoc("Guarded", 1, 1, always, "", `[]`), "")
	f := e.create(e.own(), factDoc("F", "", `[]`), "")
	// Tamper with stored content directly on disk (bypassing Core).
	raw, err := sql.Open("sqlite", "file:///"+filepath.ToSlash(e.path)+"?mode=rw")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, s := range []string{"DROP TRIGGER trg_revisions_immutable",
		"UPDATE resource_revisions SET content_json = replace(content_json, 'Follow', 'Ignore') WHERE id = '" + x.RevisionID + "'",
		"UPDATE resource_revisions SET content_json = replace(content_json, '30', '31') WHERE id = '" + f.RevisionID + "'"} {
		if _, err := raw.ExecContext(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	r := e.eval(e.own(), Request{Context: reqCtx(t, `{"explicit_resource_ids":["`+f.ResourceID+`"]}`)})
	if r.Status != rules.StatusMandatoryIncomplete || !hasError(r, ErrMandatoryCorrupt, x.ResourceID) || len(r.MandatoryResources) != 0 {
		t.Fatalf("corrupt mandatory: %s %+v", r.Status, r.Errors)
	}
	if omission(r, f.ResourceID) != OmitCorrupt || len(r.ConditionalResources) != 0 {
		t.Fatalf("corrupt optional: %+v", r.Omissions)
	}
}

func TestValidityAndLifecycle(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	expired := e.create(own, factDoc("Old", `{"effective_from":null,"effective_until":"2026-01-01T00:00:00.000Z"}`, `[]`), "")
	future := e.create(own, factDoc("Future", `{"effective_from":"2027-01-01T00:00:00.000Z","effective_until":null}`, `[]`), "")
	dep := e.create(own, factDoc("Deprecated", "", `[]`), "")
	e.setState(dep.ResourceID, "deprecated")
	inactive := e.create(own, factDoc("Inactive", "", `[]`), "")
	e.setState(inactive.ResourceID, "inactive")
	list := `["` + expired.ResourceID + `","` + future.ResourceID + `","` + dep.ResourceID + `","` + inactive.ResourceID + `"]`
	r := e.eval(own, Request{Context: reqCtx(t, `{"explicit_resource_ids":`+list+`}`)})
	if ids_(r.ConditionalResources) != dep.ResourceID || omission(r, expired.ResourceID) != OmitExpired ||
		omission(r, future.ResourceID) != OmitExpired || omission(r, inactive.ResourceID) != OmitUnavailable {
		t.Fatalf("%s %+v", ids_(r.ConditionalResources), r.Omissions)
	}
	// Time moves: the future fact becomes effective.
	e.clk.Set(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))
	r = e.eval(own, Request{Context: reqCtx(t, `{"explicit_resource_ids":["`+future.ResourceID+`"]}`)})
	if ids_(r.ConditionalResources) != future.ResourceID {
		t.Fatal("validity not re-evaluated against current time")
	}
}

func TestConflictsAndSupersession(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	g := `{"tier":2,"conflict_group":"timeouts"}`
	a := e.create(own, factDoc("A", "", `[]`), g)
	b := e.create(own, factDoc("B", "", `[]`), g)
	list := `{"explicit_resource_ids":["` + a.ResourceID + `","` + b.ResourceID + `"]}`
	r := e.eval(own, Request{Context: reqCtx(t, list)})
	if r.Status != rules.StatusConflict || len(r.Conflicts) != 1 || r.Conflicts[0].Resolution != Unresolved ||
		len(r.ConditionalResources) != 2 || len(r.ConditionalResources[0].ConflictIDs) != 1 {
		t.Fatalf("equal authority: %s %+v", r.Status, r.Conflicts)
	}
	if rules.Decision(r.Status, false) != rules.DecisionConflict {
		t.Fatal("conflict decision")
	}
	// Higher authority prevails; the lower one is withheld.
	e.setTrust(b.ResourceID, "organization_trusted")
	r = e.eval(own, Request{Context: reqCtx(t, list)})
	if r.Status != rules.StatusComplete || ids_(r.ConditionalResources) != b.ResourceID || omission(r, a.ResourceID) != OmitOverridden ||
		r.Conflicts[0].Resolution != ResolvedByAuthority || r.ConditionalResources[0].Authority != AuthorityOrganization {
		t.Fatalf("authority: %s %+v %+v", r.Status, r.Conflicts, r.Omissions)
	}
	// Valid supersession (same owner, equal authority) excludes the target.
	c := e.create(own, factDoc("C", "", `[]`), "")
	d := e.create(own, factDoc("D", "", `[]`), `{"tier":2,"supersedes":["`+c.ResourceID+`"]}`)
	pair := `{"explicit_resource_ids":["` + c.ResourceID + `","` + d.ResourceID + `"]}`
	r = e.eval(own, Request{Context: reqCtx(t, pair)})
	if ids_(r.ConditionalResources) != d.ResourceID || omission(r, c.ResourceID) != OmitSuperseded {
		t.Fatalf("supersession: %s %+v", ids_(r.ConditionalResources), r.Omissions)
	}
	// Equal authority but another owner: the declaration is ignored.
	u2 := e.user("resource.create", "resource.activate", "resource.read", "resource.list")
	x := e.create(u2, factDoc("X", "", `[]`), `{"tier":2,"supersedes":["`+c.ResourceID+`"]}`)
	r = e.eval(own, Request{Context: reqCtx(t, `{"explicit_resource_ids":["`+c.ResourceID+`","`+x.ResourceID+`"]}`)})
	if len(r.ConditionalResources) != 2 || !hasError(r, ErrInvalidSupersession, x.ResourceID) || r.ConditionalResources[1].TrustLevel != "locally_trusted" {
		t.Fatalf("cross-owner supersession: %s %+v", ids_(r.ConditionalResources), r.Errors)
	}
	// Lower authority cannot supersede higher authority.
	e.setTrust(c.ResourceID, "organization_trusted")
	r = e.eval(own, Request{Context: reqCtx(t, pair)})
	if len(r.ConditionalResources) != 2 || !hasError(r, ErrInvalidSupersession, d.ResourceID) {
		t.Fatalf("invalid supersession: %s %+v", ids_(r.ConditionalResources), r.Errors)
	}
	// Untrusted (agent-created) content is information only, and a
	// declaration on it cannot remove a trusted resource.
	ag := e.agent(e.owner, 2, "resource.create", "resource.activate", "resource.read", "resource.list")
	u := e.create(ag, ruleDoc("Agent rule", 1, 1000, always, "", `[]`), `{"supersedes":["`+a.ResourceID+`"]}`)
	r = e.eval(own, Request{Context: reqCtx(t, `{"explicit_resource_ids":["`+u.ResourceID+`","`+a.ResourceID+`"]}`)})
	if len(r.MandatoryResources) != 0 || len(r.ConditionalResources) != 2 {
		t.Fatalf("untrusted: %+v", r.ConditionalResources)
	}
	for _, x := range r.ConditionalResources {
		if x.ResourceID == u.ResourceID && (x.Presentation != PresentInformation || x.Authority != AuthorityUntrusted || x.Tier != 2) {
			t.Fatalf("untrusted ref %+v", x)
		}
	}
}

func TestMandatoryConflictTier1(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	a := e.create(own, ruleDoc("A", 1, 1, always, "", `[]`), `{"conflict_group":"g"}`)
	b := e.create(own, ruleDoc("B", 1, 1, always, "", `[]`), `{"conflicts_with":["`+a.ResourceID+`"]}`)
	r := e.eval(own, Request{})
	if r.Status != rules.StatusConflict || len(r.Conflicts) != 1 || r.Conflicts[0].Type != "conflicts_with" || len(r.MandatoryResources) != 2 {
		t.Fatalf("%s %+v", r.Status, r.Conflicts)
	}
	e.setTrust(b.ResourceID, "system_trusted")
	r = e.eval(own, Request{})
	if r.Status != rules.StatusComplete || ids_(r.MandatoryResources) != b.ResourceID || omission(r, a.ResourceID) != OmitOverridden {
		t.Fatalf("core wins: %s %s %+v", r.Status, ids_(r.MandatoryResources), r.Omissions)
	}
}

func TestBudget(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	m := e.create(own, ruleDoc("M", 1, 1, always, "", `[]`), "")
	f1 := e.create(own, factDoc("F1", "", `[]`), `{"priority":9,"matching":`+match(always)+`}`)
	f2 := e.create(own, factDoc("F2", "", `[]`), `{"priority":1,"matching":`+match(always)+`}`)
	full := e.eval(own, Request{})
	if full.Status != rules.StatusComplete || ids_(full.ConditionalResources) != f1.ResourceID+","+f2.ResourceID {
		t.Fatalf("baseline %s %s", full.Status, ids_(full.ConditionalResources))
	}
	ms, s1 := full.MandatoryResources[0].ContentSize, full.ConditionalResources[0].ContentSize
	r := e.eval(own, Request{MaxContentBytes: ms + s1})
	if r.Status != rules.StatusOptionalOmissions || ids_(r.ConditionalResources) != f1.ResourceID || omission(r, f2.ResourceID) != OmitBudget ||
		r.Delivery.MandatoryBytes != ms || r.Delivery.OptionalBytes != s1 || *r.Delivery.Budget != ms+s1 {
		t.Fatalf("optional budget: %s %+v %+v", r.Status, r.Omissions, r.Delivery)
	}
	// Mandatory content never truncated: overflow is explicit.
	r = e.eval(own, Request{MaxContentBytes: ms - 1, IncludeContent: true})
	if r.Status != rules.StatusMandatoryOverflow || r.MandatoryComplete || !hasError(r, ErrMandatoryOverflow, "") || !hasError(r, ErrEnforcementLimitation, "") ||
		len(r.ConditionalResources) != 0 || r.MandatoryResources[0].DeliveryStatus != DeliveryUndelivered || r.Delivery.MandatoryBytes != ms {
		t.Fatalf("overflow: %s %+v", r.Status, r.Errors)
	}
	if !strings.Contains(r.Errors[0].Message, itoa(int(ms))) || r.MandatoryResources[0].ResourceID != m.ResourceID {
		t.Fatal("overflow must report the required capacity and inventory")
	}
	// Content delivery: exact canonical bytes with matching digest.
	r = e.eval(own, Request{IncludeContent: true})
	if r.MandatoryResources[0].DeliveryStatus != DeliveryIncluded || int64(len(r.MandatoryResources[0].Content)) != ms {
		t.Fatal("content delivery")
	}
}

type reqSource []Requirement

func (s reqSource) Requirements(context.Context, storage.Q, authorization.Subject, string) ([]Requirement, error) {
	return s, nil
}

func TestAcknowledgments(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	x := e.create(own, ruleDoc("Policy", 1, 1, always, "", `[]`), "")
	rev := x.RevisionID
	e.eng.Requirements = reqSource{{ID: "req-1", Title: "Read the policy", ResourceID: &x.ResourceID, RevisionID: &rev, ValidFor: 24 * time.Hour}}
	ag := e.agent(e.owner, 1, "resource.list", "resource.read")
	r := e.eval(ag, Request{})
	if r.Status != rules.StatusBlocked || len(r.BlockingRequirements) != 1 || r.BlockingRequirements[0].State != AckRequired ||
		!r.AckBlocked() || rules.Decision(r.Status, r.AckBlocked()) != rules.DecisionRequireAck || !hasError(r, ErrEnforcementLimitation, "") {
		t.Fatalf("required: %s %+v %+v", r.Status, r.BlockingRequirements, r.Errors)
	}
	ack := func(principal, status string, rv *string) {
		e.tx(func(tx *storage.Tx) error {
			return tx.InsertAcknowledgment(ctx, &storage.Acknowledgment{ID: ids.New(), RequirementID: "req-1", ResourceID: &x.ResourceID, RevisionID: rv,
				PrincipalID: principal, AcknowledgedAt: clock.Format(e.clk.Now()), EvidenceType: "interactive", VerificationStatus: status})
		})
	}
	// An agent cannot acknowledge for the person; unverified does not count.
	ack(ag.Subject.PrincipalID, "verified", &rev)
	ack(e.owner, "unverified", &rev)
	if r = e.eval(ag, Request{}); r.BlockingRequirements[0].State != AckUnverified {
		t.Fatalf("unverified: %+v", r.BlockingRequirements)
	}
	ack(e.owner, "verified", &rev)
	if r = e.eval(ag, Request{}); r.Status != rules.StatusComplete || len(r.BlockingRequirements) != 0 || r.Requirements[0].State != AckVerified {
		t.Fatalf("verified: %s %+v", r.Status, r.Requirements)
	}
	e.clk.Advance(25 * time.Hour)
	if r = e.eval(ag, Request{}); r.Status != rules.StatusBlocked || r.BlockingRequirements[0].State != AckExpired {
		t.Fatalf("expired: %s %+v", r.Status, r.BlockingRequirements)
	}
	// A new revision needs a new acknowledgment.
	other := ids.New()
	e.eng.Requirements = reqSource{{ID: "req-1", ResourceID: &x.ResourceID, RevisionID: &other}}
	if r = e.eval(ag, Request{}); r.BlockingRequirements[0].State != AckRevisionChange {
		t.Fatalf("revision: %+v", r.BlockingRequirements)
	}
	// Non-overridable requirements admit no exception.
	e.eng.Requirements = reqSource{{ID: "req-2", NonOverridable: true, ExceptionApplies: true}, {ID: "req-3", ExceptionApplies: true}}
	if r = e.eval(ag, Request{}); len(r.BlockingRequirements) != 1 || r.BlockingRequirements[0].RequirementID != "req-2" {
		t.Fatalf("exception: %+v", r.BlockingRequirements)
	}
	// A lifecycle-capable host is not told about an enforcement limitation.
	ag2 := e.agent(e.owner, 2, "resource.list", "resource.read")
	if r = e.eval(ag2, Request{}); hasError(r, ErrEnforcementLimitation, "") || !r.Delivery.CanBlock || r.Delivery.EnforcementVerified {
		t.Fatal("capability reporting")
	}
}

func TestFreshnessDeterminismAudit(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	e.create(own, ruleDoc("One", 1, 1, always, "", `[]`), "")
	ag := e.agent(e.owner, 2, "resource.list", "resource.read")
	a := e.eval(ag, Request{})
	b := e.eval(ag, Request{})
	strip := func(r *Result) string {
		c := *r
		c.EvaluationID, c.EvaluatedAt = "", ""
		s, _ := canonjson.Marshal(&c)
		return string(s)
	}
	if strip(a) != strip(b) {
		t.Fatal("nondeterministic result")
	}
	if a.AgentInstanceID == nil || a.Delivery.EnforcementCapability != CapLifecycle {
		t.Fatal("agent identity")
	}
	// A second agent sees a change committed after the first evaluation.
	two := e.create(own, ruleDoc("Two", 1, 1, cond("project_id", "equals", `"p"`), "", `[]`), "")
	ag2 := e.agent(e.owner, 1, "resource.list", "resource.read")
	r := e.eval(ag2, Request{})
	if r.ChangeSequence <= a.ChangeSequence || r.MandatoryEvaluated != 2 || r.Status != rules.StatusMandatoryIncomplete {
		t.Fatalf("freshness: %d/%d %d %s", r.ChangeSequence, a.ChangeSequence, r.MandatoryEvaluated, r.Status)
	}
	// The incomplete evaluation was audited without context values.
	evs, err := e.db.Read().AuditEvents(ctx, storage.AuditFilter{EventTypes: []string{"evaluation." + rules.StatusMandatoryIncomplete}, Limit: 10})
	if err != nil || len(evs) != 1 || *evs[0].TargetID != r.EvaluationID {
		t.Fatalf("audit: %v %d", err, len(evs))
	}
	got, _ := evs[0].Details["resource_ids"].([]any)
	if len(got) != 1 || got[0] != two.ResourceID {
		t.Fatalf("audit details %v", evs[0].Details)
	}
	// Complete evaluations are not audited.
	all, _ := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 1000})
	for _, ev := range all {
		if strings.HasPrefix(ev.EventType, "evaluation.") && ev.EventType != "evaluation."+rules.StatusMandatoryIncomplete {
			t.Fatalf("unexpected %s", ev.EventType)
		}
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.eng.Evaluate(c, own, Request{}); err == nil || errors.Is(err, nil) {
		t.Fatal("cancelled evaluation succeeded")
	}
}
