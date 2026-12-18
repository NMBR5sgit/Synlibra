package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/evaluation"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

func ruleDocument(name, expr, unknown string) json.RawMessage {
	b := `"enforcement":"mandatory","conflict_handling":"surface_conflict"`
	if unknown != "" {
		b += `,"unknown_context":"` + unknown + `"`
	}
	return json.RawMessage(`{"format":"synlibra.resource","format_version":"1.0.0","resource":{"type":"standing_rule","name":"` + name + `",
		"version":"1.0.0","publisher":{"id":"example.publisher","name":"Example"},"tags":["t"],"license":{"spdx":"MIT","url":null},
		"compatibility":{"minimum_core_version":"1.0.0","maximum_core_version":null,"required_features":["resource.lifecycle"]}},
		"dependencies":[],"attachments":[],"payload":{"rule":{"rule_id":"example.` + name + `","instruction":"Follow ` + name + `.","priority":10,"tier":1,
		"matching":{"language":"synlibra.match","version":"1.0.0","expression":` + expr + `},"behavior":{` + b + `}}}}`)
}

type fakeRequirements []evaluation.Requirement

func (r fakeRequirements) Requirements(context.Context, storage.Q, authorization.Subject, string) ([]evaluation.Requirement, error) {
	return r, nil
}

func TestRetrieveAndEvaluateEndToEnd(t *testing.T) {
	f := newAuthzFixture(t, nil)
	c := f.client(t, true)
	call := func(method string, params map[string]any, out any) error {
		return c.Call(ctxT(t), method, nil, params, out)
	}
	create := func(doc json.RawMessage) resources.MutationResult {
		var r resources.MutationResult
		if err := call("resource.create", map[string]any{"document": doc, "expected_scope": "personal", "change_reason": "t", "initial_state": "active"}, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	always := create(ruleDocument("always", `{"operator":"always"}`, ""))
	if always.EffectiveTier != 1 {
		t.Fatalf("tier %d", always.EffectiveTier)
	}
	var out RetrieveResult
	if err := call("resource.retrieve", map[string]any{}, &out); err != nil {
		t.Fatal(err)
	}
	if out.Status != "complete" || out.MandatoryCount != 1 || out.MandatoryResources[0].ResourceID != always.ResourceID ||
		len(out.MandatoryResources[0].Content) == 0 || out.MandatoryResources[0].DeliveryStatus != "content_included" || out.Delivery.EnforcementVerified {
		t.Fatalf("retrieve %+v", out)
	}
	var ev EvaluateRulesResult
	op := ids.New()
	if err := call("resource.evaluate_rules", map[string]any{"operation_id": op}, &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Decision != "allow" || len(ev.MatchedRules) != 1 || ev.OperationID == nil || *ev.OperationID != op || ev.DecisionID == "" {
		t.Fatalf("evaluate %+v", ev)
	}
	// include_content=false returns references only.
	var bare RetrieveResult
	if err := call("resource.retrieve", map[string]any{"include_content": false}, &bare); err != nil || len(bare.MandatoryResources[0].Content) != 0 ||
		bare.MandatoryResources[0].DeliveryStatus != "reference_only" {
		t.Fatalf("no content: %+v %v", bare.MandatoryResources, err)
	}

	// A rule whose applicability is unknown makes the set incomplete and the
	// decision non-permissive until the context is supplied.
	needs := create(ruleDocument("needs_project", `{"field":"project_id","operator":"equals","value":"p1"}`, ""))
	if err := call("resource.retrieve", map[string]any{}, &out); err != nil || out.Status != "incomplete" || out.MandatoryComplete {
		t.Fatalf("incomplete: %+v %v", out.Status, err)
	}
	if err := call("resource.evaluate_rules", map[string]any{}, &ev); err != nil || ev.Decision != "incomplete" {
		t.Fatalf("decision %+v %v", ev.Decision, err)
	}
	if err := call("resource.retrieve", map[string]any{"context": map[string]any{"project_id": "p1"}}, &out); err != nil ||
		out.Status != "complete" || out.MandatoryCount != 2 {
		t.Fatalf("with context: %+v %v", out.Status, err)
	}
	// A budget below the mandatory set is explicit, never silently truncated.
	if err := call("resource.retrieve", map[string]any{"context": map[string]any{"project_id": "p1"}, "limits": map[string]any{"maximum_content_bytes": 10}}, &out); err != nil ||
		out.Status != "incomplete" || out.EvaluationStatus != "mandatory_context_overflow" || out.MandatoryResources[0].DeliveryStatus != "not_delivered" {
		t.Fatalf("overflow: %+v %v", out.Status, err)
	}
	// The incomplete evaluations were audited.
	evs, err := f.srv.deps.DB.Read().AuditEvents(context.Background(), storage.AuditFilter{Limit: 50, EventTypes: []string{"evaluation.mandatory_context_incomplete"}})
	if err != nil || len(evs) < 2 {
		t.Fatalf("audit %d %v", len(evs), err)
	}
	_ = needs

	// Request validation: verified fields cannot be supplied; unknown params fail.
	wantCode(t, call("resource.retrieve", map[string]any{"context": map[string]any{"principal_id": "x"}}, nil), errs.APIInvalidRequest)
	wantCode(t, call("resource.retrieve", map[string]any{"context": map[string]any{"nope": "x"}}, nil), errs.APIInvalidRequest)
	wantCode(t, call("resource.retrieve", map[string]any{"bogus": 1}, nil), errs.APIInvalidRequest)
	wantCode(t, call("resource.retrieve", map[string]any{"limits": map[string]any{"maximum_results": 0}}, nil), errs.APIInvalidRequest)
	wantCode(t, call("resource.evaluate_rules", map[string]any{"operation_id": "nope"}, nil), errs.APIInvalidRequest)
}

func TestChangesAndAudit(t *testing.T) {
	f := newAuthzFixture(t, nil)
	c := f.client(t, true)
	call := func(method string, params map[string]any, out any) error {
		return c.Call(ctxT(t), method, nil, params, out)
	}
	var r1, r2 resources.MutationResult
	for i, out := range []*resources.MutationResult{&r1, &r2} {
		if err := call("resource.create", map[string]any{"document": factDocument("F"+string(rune('A'+i)), "[]"), "expected_scope": "personal", "change_reason": "t"}, out); err != nil {
			t.Fatal(err)
		}
	}
	var ch ChangesResult
	if err := call("changes.get_since", map[string]any{"after_sequence": 0}, &ch); err != nil || ch.FullRefresh || len(ch.Changes) < 2 || ch.LastSequence != ch.LatestSequence || ch.HasMore {
		t.Fatalf("changes %+v %v", ch, err)
	}
	seen := map[string]bool{}
	for _, x := range ch.Changes {
		if x.EntityType == "resource" && x.EntityID != nil {
			seen[*x.EntityID] = true
		}
	}
	if !seen[r1.ResourceID] || !seen[r2.ResourceID] {
		t.Fatalf("owner's resource changes missing: %+v", ch.Changes)
	}
	// Paging resumes from last_sequence.
	var p1, p2 ChangesResult
	if err := call("changes.get_since", map[string]any{"after_sequence": 0, "maximum_results": 1}, &p1); err != nil || !p1.HasMore || len(p1.Changes) != 1 {
		t.Fatalf("page 1 %+v %v", p1, err)
	}
	if err := call("changes.get_since", map[string]any{"after_sequence": p1.LastSequence, "maximum_results": 1000}, &p2); err != nil || p2.Changes[0].Sequence <= p1.LastSequence {
		t.Fatalf("page 2 %+v %v", p2, err)
	}
	// A client ahead of Core must reload.
	if err := call("changes.get_since", map[string]any{"after_sequence": ch.LatestSequence + 1000}, &ch); err != nil || !ch.FullRefresh || len(ch.Changes) != 0 {
		t.Fatalf("ahead: %+v %v", ch, err)
	}
	wantCode(t, call("changes.get_since", map[string]any{"after_sequence": -1}, nil), errs.APIInvalidRequest)
	wantCode(t, call("changes.get_since", map[string]any{"after_sequence": 0, "maximum_results": 5000}, nil), errs.APIInvalidRequest)

	var au AuditResult
	if err := call("audit.get_events", map[string]any{"after_sequence": 0, "maximum_results": 1}, &au); err != nil || len(au.Events) != 1 || !au.HasMore || au.LastSequence != au.Events[0].Sequence {
		t.Fatalf("audit %+v %v", au, err)
	}
	if err := call("audit.get_events", map[string]any{"filters": map[string]any{"target_id": r1.ResourceID}}, &au); err != nil || len(au.Events) == 0 {
		t.Fatalf("audit target %+v %v", au, err)
	}
	for _, e := range au.Events {
		if e.TargetID == nil || *e.TargetID != r1.ResourceID {
			t.Fatalf("filter ignored: %+v", e)
		}
	}
	wantCode(t, call("audit.get_events", map[string]any{"filters": map[string]any{"event_types": []string{"x"}}}, nil), errs.APIInvalidRequest)
}

func TestPolicyAndMaintenance(t *testing.T) {
	f := newAuthzFixture(t, nil)
	c := f.client(t, true)
	call := func(method string, params map[string]any, out any) error {
		return c.Call(ctxT(t), method, nil, params, out)
	}
	var st PolicyStatusResult
	if err := call("policy.get_status", map[string]any{}, &st); err != nil || st.EnrollmentStatus != "not_enrolled" || st.SyncRequired || !st.WithinOfflinePeriod || st.VerificationStatus != "not_applicable" {
		t.Fatalf("standalone %+v %v", st, err)
	}
	var rq PolicyRequirementsResult
	if err := call("policy.get_requirements", map[string]any{}, &rq); err != nil || rq.PolicyEvaluation != "complete" || len(rq.Requirements) != 0 {
		t.Fatalf("standalone requirements %+v %v", rq, err)
	}
	var as AckStatusResult
	if err := call("acknowledgment.get_status", map[string]any{}, &as); err != nil || as.Blocking || !as.Determinable || len(as.Requirements) != 0 {
		t.Fatalf("standalone acks %+v %v", as, err)
	}
	// Enrolled without a verified policy: an empty list must not read as "no restrictions".
	org := ids.New()
	if err := f.srv.deps.DB.WithTx(context.Background(), func(tx *storage.Tx) error {
		return tx.PutPolicyState(context.Background(), &storage.PolicyState{OrganizationID: &org})
	}); err != nil {
		t.Fatal(err)
	}
	if err := call("policy.get_status", map[string]any{}, &st); err != nil || st.EnrollmentStatus != "enrolled" || !st.SyncRequired || st.VerificationStatus != "none" ||
		st.OrganizationID == nil || *st.OrganizationID != org {
		t.Fatalf("enrolled %+v %v", st, err)
	}
	if err := call("policy.get_requirements", map[string]any{}, &rq); err != nil || rq.PolicyEvaluation != "incomplete" || rq.Reason == nil || *rq.Reason != "policy_not_verified" {
		t.Fatalf("enrolled requirements %+v %v", rq, err)
	}
	if err := call("acknowledgment.get_status", map[string]any{}, &as); err != nil || as.Determinable {
		t.Fatalf("enrolled acks %+v %v", as, err)
	}
	wantCode(t, call("policy.get_status", map[string]any{"x": 1}, nil), errs.APIInvalidRequest)

	var hc HealthCheckResult
	if err := call("maintenance.health_check", map[string]any{"verify_blob_hashes": true}, &hc); err != nil || hc.State != storage.HealthOK || hc.AuditFirstBadSeq != 0 {
		t.Fatalf("health %+v %v", hc, err)
	}
}

func TestAcknowledgmentEndToEnd(t *testing.T) {
	rev := ""
	f := newAuthzFixture(t, func(s *Server) {
		s.deps.Requirements = fakeRequirements{
			{ID: "org.policy.a", Title: "A", RevisionID: &rev, ValidFor: time.Hour},
			{ID: "org.policy.b", Title: "B"},
		}
	})
	c := f.client(t, true)
	call := func(key *string, method string, params map[string]any, out any) error {
		return c.Call(ctxT(t), method, key, params, out)
	}
	// The requirement is bound to a real resource revision (the table keeps a foreign key).
	var doc resources.MutationResult
	if err := call(nil, "resource.create", map[string]any{"document": factDocument("Policy text", "[]"), "expected_scope": "personal", "change_reason": "t"}, &doc); err != nil {
		t.Fatal(err)
	}
	rev = doc.RevisionID
	var as AckStatusResult
	if err := call(nil, "acknowledgment.get_status", map[string]any{}, &as); err != nil || !as.Blocking || len(as.Requirements) != 2 || as.Requirements[0].State != "required" {
		t.Fatalf("status %+v %v", as, err)
	}
	// Blocking requirements block the evaluation, advisory for a direct caller.
	var rr RetrieveResult
	if err := call(nil, "resource.retrieve", map[string]any{}, &rr); err != nil || rr.Status != "blocked" || len(rr.BlockingRequirements) != 2 {
		t.Fatalf("blocked %+v %v", rr.Status, err)
	}
	// Invalid submissions: unknown requirement, wrong revision, bad evidence.
	ev := map[string]any{"type": "interactive_local"}
	wantCode(t, call(nil, "acknowledgment.submit", map[string]any{"requirement_id": "nope", "evidence": ev}, nil), errs.AckInvalid)
	wantCode(t, call(nil, "acknowledgment.submit", map[string]any{"requirement_id": "org.policy.a", "revision_id": ids.New(), "evidence": ev}, nil), errs.AckInvalid)
	wantCode(t, call(nil, "acknowledgment.submit", map[string]any{"requirement_id": "org.policy.a", "evidence": ev}, nil), errs.AckInvalid)
	wantCode(t, call(nil, "acknowledgment.submit", map[string]any{"requirement_id": "org.policy.a", "revision_id": rev, "evidence": map[string]any{"type": "self_declared"}}, nil), errs.APIInvalidRequest)
	// A host-reported claim is stored but never satisfies the requirement.
	var sub AckSubmitResult
	if err := call(nil, "acknowledgment.submit", map[string]any{"requirement_id": "org.policy.b", "evidence": map[string]any{"type": "host_reported", "host_event_id": "e1"}}, &sub); err != nil ||
		sub.VerificationStatus != "unverified" || sub.RequirementStatus != "acknowledged_unverified" {
		t.Fatalf("unverified %+v %v", sub, err)
	}
	// A direct, interactive local acknowledgment is verified; replay is idempotent.
	key := "ack-" + ids.New()
	p := map[string]any{"requirement_id": "org.policy.a", "revision_id": rev, "evidence": ev}
	if err := call(&key, "acknowledgment.submit", p, &sub); err != nil || sub.VerificationStatus != "verified" || sub.RequirementStatus != "satisfied" {
		t.Fatalf("verified %+v %v", sub, err)
	}
	var again AckSubmitResult
	if err := call(&key, "acknowledgment.submit", p, &again); err != nil || again.AcknowledgmentID != sub.AcknowledgmentID {
		t.Fatalf("replay %+v %v", again, err)
	}
	acks, err := f.srv.deps.DB.Read().AcknowledgmentsOf(context.Background(), f.owner, "org.policy.a")
	if err != nil || len(acks) != 1 {
		t.Fatalf("stored %d %v", len(acks), err)
	}
	if err := call(nil, "acknowledgment.get_status", map[string]any{}, &as); err != nil || !as.Blocking || as.Requirements[0].State != "verified" || as.Requirements[1].State != "acknowledged_unverified" {
		t.Fatalf("after %+v %v", as, err)
	}
	var rq PolicyRequirementsResult
	if err := call(nil, "policy.get_requirements", map[string]any{}, &rq); err != nil || len(rq.Requirements) != 2 || !strings.Contains(rq.Requirements[1].State, "unverified") {
		t.Fatalf("requirements %+v %v", rq, err)
	}
	evs, err := f.srv.deps.DB.Read().AuditEvents(context.Background(), storage.AuditFilter{Limit: 10, EventTypes: []string{"acknowledgment.submitted"}})
	if err != nil || len(evs) != 2 {
		t.Fatalf("ack audit %d %v", len(evs), err)
	}
}

func TestGovernanceMethodsEnforceAuthorizationAndScope(t *testing.T) {
	f := newAuthzFixture(t, nil)
	ctx := context.Background()
	// The owner acts so the audit log has events; the limited user did nothing.
	c := f.client(t, true)
	if err := c.Call(ctxT(t), "resource.create", nil, map[string]any{"document": factDocument("X", "[]"), "expected_scope": "personal", "change_reason": "t"}, nil); err != nil {
		t.Fatal(err)
	}
	sess := &Session{ID: ids.New(), PrincipalID: f.other, PrincipalType: "local_user", Negotiated: true}
	call := func(method, params string, h func(context.Context, *Session, *protocol.Request) (any, error)) (any, error) {
		return h(ctx, sess, &protocol.Request{RequestID: ids.New(), Method: method, Params: json.RawMessage(params)})
	}
	handlers := map[string]func(context.Context, *Session, *protocol.Request) (any, error){
		"audit.get_events": f.srv.auditEvents, "changes.get_since": f.srv.changesSince, "policy.get_status": f.srv.policyStatus,
		"policy.get_requirements": f.srv.policyRequirements, "acknowledgment.get_status": f.srv.ackStatus,
		"resource.retrieve": f.srv.resourceRetrieve, "resource.evaluate_rules": f.srv.resourceEvaluateRules,
	}
	for m, h := range handlers {
		if _, err := call(m, `{}`, h); errs.CodeOf(err) != errs.PermissionDenied {
			t.Errorf("%s without permission: %v", m, err)
		}
	}
	if _, err := call("maintenance.health_check", `{}`, f.srv.healthCheck); errs.CodeOf(err) != errs.PermissionDenied {
		t.Errorf("health_check without permission: %v", err)
	}
	if _, err := call("acknowledgment.submit", `{"requirement_id":"r","evidence":{"type":"interactive_local"}}`, f.srv.ackSubmit); errs.CodeOf(err) != errs.PermissionDenied {
		t.Errorf("submit without permission: %v", err)
	}
	// audit.read on the user's own scope reveals only that person's events.
	err := f.srv.deps.DB.WithTx(ctx, func(tx *storage.Tx) error {
		by := f.owner
		g := &storage.Grant{ID: ids.New(), PrincipalID: f.other, Permission: "audit.read", ScopeType: authorization.ScopeUser, ScopeID: &f.other, GrantSource: "local", GrantedBy: &by}
		if err := tx.InsertGrant(ctx, g); err != nil {
			return err
		}
		gen, _, err := tx.Generations(ctx)
		if err != nil {
			return err
		}
		return tx.SetSetting(ctx, storage.SettingAuthzGeneration, gen+1, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := call("audit.get_events", `{}`, f.srv.auditEvents)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range out.(*AuditResult).Events {
		if e.ActorPrincipalID == nil || *e.ActorPrincipalID != f.other {
			t.Fatalf("scope restriction leaked another actor's event: %+v", e)
		}
	}
	// Changes are still reported to a person who cannot read the resource,
	// but without disclosing which resource it was.
	if err := f.srv.deps.DB.WithTx(ctx, func(tx *storage.Tx) error {
		by := f.owner
		g := &storage.Grant{ID: ids.New(), PrincipalID: f.other, Permission: "resource.list", ScopeType: authorization.ScopeUser, ScopeID: &f.other, GrantSource: "local", GrantedBy: &by}
		if err := tx.InsertGrant(ctx, g); err != nil {
			return err
		}
		gen, _, err := tx.Generations(ctx)
		if err != nil {
			return err
		}
		return tx.SetSetting(ctx, storage.SettingAuthzGeneration, gen+1, nil)
	}); err != nil {
		t.Fatal(err)
	}
	chg, err := call("changes.get_since", `{}`, f.srv.changesSince)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, x := range chg.(*ChangesResult).Changes {
		if x.EntityType == "resource" {
			n++
			if x.EntityID != nil {
				t.Fatalf("unreadable resource id disclosed: %+v", x)
			}
		}
	}
	if n == 0 {
		t.Fatal("changes must still be signalled")
	}
	all, _ := f.srv.deps.DB.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 100})
	if len(all) == 0 {
		t.Fatal("test needs audit events from other actors")
	}
}

func TestAgentAcknowledgmentVerification(t *testing.T) {
	f := newAuthzFixture(t, func(s *Server) { s.deps.Requirements = fakeRequirements{{ID: "org.policy.a", Title: "A"}} })
	ctx := context.Background()
	agent := func(level int) *Session {
		p, inst := ids.New(), ids.New()
		err := f.srv.deps.DB.WithTx(ctx, func(tx *storage.Tx) error {
			if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: p, Type: "agent", DisplayName: "a", Source: "local", Status: "active"}); err != nil {
				return err
			}
			if err := tx.InsertAgentInstance(ctx, &storage.AgentInstance{ID: inst, PrincipalID: p, UserPrincipalID: f.owner, MachineID: f.machine, AgentType: "t",
				AgentName: "a", AdapterVersion: "1", CoreAPIVersion: "1.0", CapabilityLevel: level, Status: "active"}); err != nil {
				return err
			}
			by := f.owner
			for _, perm := range []string{"acknowledgment.record", "acknowledgment.view"} {
				if err := tx.InsertGrant(ctx, &storage.Grant{ID: ids.New(), PrincipalID: p, Permission: perm, ScopeType: authorization.ScopeUser, ScopeID: &f.owner,
					GrantSource: "local", GrantedBy: &by}); err != nil {
					return err
				}
			}
			gen, _, err := tx.Generations(ctx)
			if err != nil {
				return err
			}
			return tx.SetSetting(ctx, storage.SettingAuthzGeneration, gen+1, nil)
		})
		if err != nil {
			t.Fatal(err)
		}
		return &Session{ID: ids.New(), PrincipalID: p, AgentInstanceID: inst, AgentPrincipalID: p, Negotiated: true}
	}
	submit := func(s *Session, evidence string) AckSubmitResult {
		t.Helper()
		out, err := f.srv.ackSubmit(ctx, s, &protocol.Request{RequestID: ids.New(), Method: "acknowledgment.submit",
			Params: json.RawMessage(`{"requirement_id":"org.policy.a","evidence":` + evidence + `}`)})
		if err != nil {
			t.Fatal(err)
		}
		return *out.(*AckSubmitResult)
	}
	host := `{"type":"host_verified_user_action","host_event_id":"evt-1"}`
	if r := submit(agent(1), host); r.VerificationStatus != "unverified" {
		t.Fatalf("advisory host cannot establish a user action: %+v", r)
	}
	if r := submit(agent(2), `{"type":"host_verified_user_action"}`); r.VerificationStatus != "unverified" {
		t.Fatalf("no host event id: %+v", r)
	}
	if r := submit(agent(2), `{"type":"interactive_local"}`); r.VerificationStatus != "unverified" {
		t.Fatalf("agents cannot claim a direct local session: %+v", r)
	}
	if r := submit(agent(2), host); r.VerificationStatus != "verified" || r.RequirementStatus != "satisfied" {
		t.Fatalf("host-verified: %+v", r)
	}
	// The acknowledgment belongs to the person, with the agent recorded as the channel.
	acks, err := f.srv.deps.DB.Read().AcknowledgmentsOf(ctx, f.owner, "org.policy.a")
	if err != nil || len(acks) != 4 || acks[0].AgentInstanceID == nil {
		t.Fatalf("stored %+v %v", acks, err)
	}
}
