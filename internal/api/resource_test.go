package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

func factDocument(name, deps string) json.RawMessage {
	return json.RawMessage(`{"format":"synlibra.resource","format_version":"1.0.0","resource":{"type":"fact","name":"` + name + `",
		"version":"1.2.0","publisher":{"id":"example.publisher","name":"Example"},"tags":["t"],"license":{"spdx":"MIT","url":null},
		"compatibility":{"minimum_core_version":"1.0.0","maximum_core_version":null,"required_features":["resource.lifecycle"]}},
		"dependencies":` + deps + `,"attachments":[],
		"payload":{"fact":{"fact_id":"example.fact","value":"v","value_type":"string"}}}`)
}

func TestResourceMethodsEndToEnd(t *testing.T) {
	f := newAuthzFixture(t, nil)
	c := f.client(t, true)
	call := func(method string, key *string, params map[string]any, out any) error {
		return c.Call(ctxT(t), method, key, params, out)
	}
	var created resources.MutationResult
	key := "create-key-" + ids.New()
	params := map[string]any{"document": factDocument("Alpha", "[]"), "expected_scope": "personal", "change_reason": "initial"}
	if err := call("resource.create", &key, params, &created); err != nil {
		t.Fatal(err)
	}
	if created.LifecycleState != "draft" || created.TrustLevel != "locally_trusted" || created.RevisionSequence != 1 {
		t.Fatalf("create %+v", created)
	}
	// Idempotent replay returns the original outcome without a second resource.
	var replay resources.MutationResult
	if err := call("resource.create", &key, params, &replay); err != nil || replay.ResourceID != created.ResourceID || replay.RevisionID != created.RevisionID {
		t.Fatalf("replay %+v %v", replay, err)
	}
	params2 := map[string]any{"document": factDocument("Other", "[]"), "expected_scope": "personal", "change_reason": "initial"}
	wantCode(t, call("resource.create", &key, params2, nil), errs.APIIdempotencyConflict)

	var got resources.GetResult
	if err := call("resource.get", nil, map[string]any{"resource_id": created.ResourceID}, &got); err != nil {
		t.Fatal(err)
	}
	if got.Content == nil || got.Resource.Name != "Alpha" || got.Resource.Version != "1.2.0" {
		t.Fatalf("get %+v", got)
	}
	wantCode(t, call("resource.get", nil, map[string]any{"resource_id": ids.New()}, nil), errs.ResourceNotFound)
	wantCode(t, call("resource.get", nil, map[string]any{"resource_id": created.ResourceID, "secret": true}, nil), errs.APIInvalidRequest)

	// Stale update.
	err := call("resource.update", nil, map[string]any{"resource_id": created.ResourceID, "expected_revision_id": ids.New(),
		"document": factDocument("Alpha 2", "[]"), "change_reason": "edit"}, nil)
	wantCode(t, err, errs.ResourceRevisionConflict)
	if e, _ := err.(*errs.E); e == nil || e.Details["current_revision_id"] != created.RevisionID {
		t.Fatalf("conflict details: %#v", err)
	}
	// Invalid content is reported with a path.
	err = call("resource.update", nil, map[string]any{"resource_id": created.ResourceID, "expected_revision_id": created.RevisionID,
		"document": json.RawMessage(strings.Replace(string(factDocument("A", "[]")), `"version":"1.2.0"`, `"version":"one"`, 1)), "change_reason": "edit"}, nil)
	wantCode(t, err, errs.ResourceInvalidContent)

	var act resources.MutationResult
	if err := call("resource.set_state", nil, map[string]any{"resource_id": created.ResourceID, "expected_revision_id": created.RevisionID,
		"new_state": "active", "reason": "ready"}, &act); err != nil || act.LifecycleState != "active" {
		t.Fatalf("activate %+v %v", act, err)
	}
	wantCode(t, call("resource.set_state", nil, map[string]any{"resource_id": created.ResourceID, "expected_revision_id": created.RevisionID,
		"new_state": "pending_validation", "reason": "nope"}, nil), errs.ResourceInvalidState)
	evs, err := f.srv.deps.DB.Read().AuditEvents(context.Background(), storage.AuditFilter{Limit: 10, EventTypes: []string{resources.EventInvalidRejected}})
	if err != nil || len(evs) != 1 {
		t.Fatalf("rejected transition audit: %d %v", len(evs), err)
	}

	// Dependent resource resolves its active dependency.
	var dep resources.MutationResult
	if err := call("resource.create", nil, map[string]any{"document": factDocument("Beta",
		`[{"resource_id":"`+created.ResourceID+`","version_constraint":"^1.0.0","required":true,"pinned_revision_id":null}]`),
		"expected_scope": "personal", "change_reason": "initial", "initial_state": "active"}, &dep); err != nil {
		t.Fatal(err)
	}
	var res resources.ResolveResult
	if err := call("resource.resolve_dependencies", nil, map[string]any{"resource_id": dep.ResourceID}, &res); err != nil || res.Status != "resolved" {
		t.Fatalf("resolve %+v %v", res, err)
	}

	// Trust change: a person raises trust; an agent is refused; org resources are OrgControlled.
	var tc resources.MutationResult
	if err := call("resource.trust_change", nil, map[string]any{"resource_id": created.ResourceID, "expected_revision_id": created.RevisionID,
		"new_trust": "verified", "reason": "promote"}, &tc); err != nil || tc.TrustLevel != "verified" {
		t.Fatalf("trust change %+v %v", tc, err)
	}
	wantCode(t, call("resource.trust_change", nil, map[string]any{"resource_id": created.ResourceID, "expected_revision_id": created.RevisionID,
		"new_trust": "verified", "reason": "same"}, nil), errs.ResourceInvalidState)
	evs2, _ := f.srv.deps.DB.Read().AuditEvents(ctxT(t), storage.AuditFilter{Limit: 5, EventTypes: []string{resources.EventTrustChanged}})
	if len(evs2) != 1 {
		t.Fatalf("trust audit %d", len(evs2))
	}

	// List, paged.
	var page resources.ListResult
	if err := call("resource.list", nil, map[string]any{"page_size": 1}, &page); err != nil || len(page.Resources) != 1 || page.Resources[0].Name != "Alpha" {
		t.Fatalf("list %+v %v", page, err)
	}
	var page2 resources.ListResult
	if err := call("resource.list", nil, map[string]any{"page_size": 1, "continuation_token": *page.ContinuationToken}, &page2); err != nil ||
		len(page2.Resources) != 1 || page2.Resources[0].Name != "Beta" {
		t.Fatalf("list page 2 %+v %v", page2, err)
	}
	wantCode(t, call("resource.list", nil, map[string]any{"page_size": 0}, nil), errs.APIInvalidRequest)

	var hist resources.RevisionResult
	if err := call("resource.get_revision", nil, map[string]any{"resource_id": created.ResourceID, "revision_id": created.RevisionID,
		"include_content": false}, &hist); err != nil || !hist.Revision.IsCurrent || hist.Content != nil {
		t.Fatalf("get_revision %+v %v", hist, err)
	}
}
