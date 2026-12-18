package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/policy"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

func policyDoc(tenant string, seq, prev int64, behavior string) map[string]any {
	return map[string]any{
		"format": policy.Format, "format_version": policy.FormatVersion, "policy_bundle_id": ids.New(), "tenant_id": tenant,
		"sequence": seq, "previous_sequence": prev, "issued_at": "2026-12-01T00:00:00.000Z", "not_before": "2026-12-01T00:00:00.000Z",
		"expires_at": nil, "minimum_core_version": "1.0.0", "signing_key_id": "org-key-1",
		"scope": map[string]any{"machine_ids": []any{}, "team_ids": []any{}, "employee_ids": []any{}},
		"policy": map[string]any{
			"mandatory_resources": []any{}, "resource_restrictions": []any{}, "storage_restrictions": []any{}, "client_restrictions": []any{},
			"enforcement_settings": map[string]any{},
			"acknowledgment_requirements": []any{map[string]any{"requirement_id": "org.ai-use", "title": "AI use", "resource_id": nil, "revision_id": nil,
				"valid_for_seconds": 0, "non_overridable": false, "rescinded": false, "scope": nil}},
			"freshness": map[string]any{"maximum_offline_duration_seconds": 3600, "behavior_after_expiration": behavior},
		},
		"resource_payloads": []any{}, "integrity": map[string]any{"algorithm": "sha256"},
	}
}

func hasError(r RetrieveResult, code string) bool {
	for _, e := range r.Errors {
		if e.Code == code {
			return true
		}
	}
	return false
}

func TestEnrolledPolicyDrivesEvaluation(t *testing.T) {
	f := newAuthzFixture(t, func(s *Server) { s.deps.Requirements = policy.Source{} })
	ctx := context.Background()
	c := f.client(t, true)
	call := func(method string, params map[string]any, out any) error {
		return c.Call(ctxT(t), method, nil, params, out)
	}
	tenant := ids.New()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := f.srv.deps.DB.WithTx(ctx, func(tx *storage.Tx) error {
		if err := tx.InsertTrustAnchor(ctx, &storage.TrustAnchor{ID: ids.New(), OrganizationID: &tenant, Kind: "organization_policy", KeyID: "org-key-1",
			Algorithm: "Ed25519", PublicKey: pub, Status: "active", ValidFrom: "2026-01-01T00:00:00.000Z"}); err != nil {
			return err
		}
		return tx.PutPolicyState(ctx, &storage.PolicyState{OrganizationID: &tenant})
	}); err != nil {
		t.Fatal(err)
	}
	mgr := &policy.Manager{DB: f.srv.deps.DB, MachineID: f.srv.deps.MachineID, CoreVersion: "1.2.0"}
	apply := func(d map[string]any) {
		t.Helper()
		b, sig, err := policy.Issue(priv, d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.Apply(ctx, b, sig); err != nil {
			t.Fatal(err)
		}
	}

	// Enrolled but nothing verified: unknown is never "unrestricted".
	var rr RetrieveResult
	if err := call("resource.retrieve", map[string]any{}, &rr); err != nil || rr.Status != "blocked" || !hasError(rr, "policy_unavailable") {
		t.Fatalf("no policy: %+v %v", rr, err)
	}
	var as AckStatusResult
	if err := call("acknowledgment.get_status", map[string]any{}, &as); err != nil || as.Determinable || len(as.Requirements) != 0 {
		t.Fatalf("ack status without policy: %+v %v", as, err)
	}
	var rq PolicyRequirementsResult
	if err := call("policy.get_requirements", map[string]any{}, &rq); err != nil || rq.PolicyEvaluation != "incomplete" {
		t.Fatalf("requirements without policy: %+v %v", rq, err)
	}

	// A verified bundle introduces the requirement; acknowledging satisfies it.
	apply(policyDoc(tenant, 1, 0, "require_reconnection"))
	if err := call("resource.retrieve", map[string]any{}, &rr); err != nil || rr.Status != "blocked" || len(rr.BlockingRequirements) != 1 {
		t.Fatalf("requirement: %+v %v", rr, err)
	}
	var sub AckSubmitResult
	if err := call("acknowledgment.submit", map[string]any{"requirement_id": "org.ai-use", "evidence": map[string]any{"type": "interactive_local"}}, &sub); err != nil || sub.RequirementStatus != "satisfied" {
		t.Fatalf("ack: %+v %v", sub, err)
	}
	if err := call("resource.retrieve", map[string]any{}, &rr); err != nil || rr.Status != "complete" || hasError(rr, "policy_stale") {
		t.Fatalf("satisfied: %+v %v", rr, err)
	}
	if err := call("policy.get_requirements", map[string]any{}, &rq); err != nil || rq.PolicyEvaluation != "complete" || len(rq.Requirements) != 1 {
		t.Fatalf("requirements: %+v %v", rq, err)
	}

	expire := func() {
		t.Helper()
		if err := f.srv.deps.DB.WithTx(ctx, func(tx *storage.Tx) error {
			st, err := tx.Q.GetPolicyState(ctx)
			if err != nil {
				return err
			}
			past := "2026-12-01T00:00:00.000Z"
			st.FreshnessDeadline = &past
			return tx.PutPolicyState(ctx, st)
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Stale under require_reconnection: managed operations are blocked.
	expire()
	if err := call("resource.retrieve", map[string]any{}, &rr); err != nil || rr.Status != "blocked" || !hasError(rr, "policy_stale") {
		t.Fatalf("stale: %+v %v", rr, err)
	}
	var st PolicyStatusResult
	if err := call("policy.get_status", map[string]any{}, &st); err != nil || !st.SyncRequired || st.VerificationStatus != "verified" {
		t.Fatalf("status: %+v %v", st, err)
	}
	// Reconnecting and confirming the policy is current restores operation.
	if _, err := mgr.ConfirmFresh(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if err := call("resource.retrieve", map[string]any{}, &rr); err != nil || rr.Status != "complete" {
		t.Fatalf("fresh again: %+v %v", rr, err)
	}
	// continue_with_restrictions keeps working but reports the staleness.
	apply(policyDoc(tenant, 2, 1, "continue_with_restrictions"))
	expire()
	if err := call("resource.retrieve", map[string]any{}, &rr); err != nil || rr.Status == "blocked" || !hasError(rr, "policy_stale") {
		t.Fatalf("continue: %+v %v", rr, err)
	}
}
