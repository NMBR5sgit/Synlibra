package resources

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// EventImported is audited for every resource revision created by a package
// import (RPS §12 phase 6, §13).
const EventImported = "resource.imported"

// ParsePackaged validates a packaged resource document (RPS §5): the full
// envelope including the managed identity fields. It returns the authored
// document (managed fields removed, canonicalized) and the managed values.
func (v *Validator) ParsePackaged(raw any) (*Document, Managed, error) {
	d, m, err := v.parsePackaged(raw)
	return d, m, toWire(err)
}

func (v *Validator) parsePackaged(raw any) (*Document, Managed, error) {
	var m Managed
	top, ok := raw.(map[string]any)
	if !ok {
		return nil, m, bad("$", "must be an object")
	}
	res, ok := top["resource"].(map[string]any)
	if !ok {
		return nil, m, bad("$.resource", "must be an object")
	}
	const p = "$.resource"
	id, _ := res["id"].(string)
	if !IsUUIDv7(id) {
		return nil, m, bad(p+".id", "must be a lowercase UUIDv7")
	}
	rev, _ := res["revision_id"].(string)
	if !IsUUIDv7(rev) {
		return nil, m, bad(p+".revision_id", "must be a lowercase UUIDv7")
	}
	seq, err := integer(res["revision_sequence"], p+".revision_sequence", 1, 1<<53)
	if err != nil {
		return nil, m, err
	}
	for _, k := range []string{"created_at", "updated_at"} {
		s, _ := res[k].(string)
		if _, err := time.Parse(time.RFC3339Nano, s); err != nil || s == "" {
			return nil, m, bad(p+"."+k, "must be an RFC 3339 UTC timestamp")
		}
	}
	m = Managed{ID: id, RevisionID: rev, RevisionSequence: seq,
		CreatedAt: res["created_at"].(string), UpdatedAt: res["updated_at"].(string)}
	authored := make(map[string]any, len(top))
	for k, val := range top {
		authored[k] = val
	}
	stripped := make(map[string]any, len(res))
	for k, val := range res {
		stripped[k] = val
	}
	for _, k := range ManagedFields {
		delete(stripped, k)
	}
	authored["resource"] = stripped
	d, err := v.parse(authored)
	if err != nil {
		return nil, m, err
	}
	for i, dep := range d.Dependencies {
		if dep.ResourceID == id {
			return nil, m, bad(fmt.Sprintf("$.dependencies[%d].resource_id", i), "a resource cannot depend on itself")
		}
	}
	return d, m, nil
}

// References returns every resource ID the document refers to: dependency
// targets, static collection members and workflow resource steps.
func References(d *Document) []string {
	var out []string
	for _, dep := range d.Dependencies {
		out = append(out, dep.ResourceID)
	}
	for _, mb := range d.Members {
		out = append(out, mb.ResourceID)
	}
	if wf, ok := d.Payload["workflow"].(map[string]any); ok {
		steps, _ := wf["steps"].([]any)
		for _, st := range steps {
			if s, ok := st.(map[string]any); ok {
				if id, ok := s["resource_id"].(string); ok {
					out = append(out, id)
				}
			}
		}
	}
	return out
}

// Remap returns a deep copy of an authored tree with resource references
// (dependency targets, pinned revisions, static members, workflow resource
// steps) rewritten through ids and revs. References that are not in the maps
// are external and kept unchanged (RPS §4.4 copy).
func Remap(tree map[string]any, ids, revs map[string]string) (map[string]any, error) {
	b, err := json.Marshal(tree)
	if err != nil {
		return nil, errs.Wrap(errs.SystemInternal, "", err)
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, errs.Wrap(errs.SystemInternal, "", err)
	}
	swap := func(m map[string]any, k string, table map[string]string) {
		if s, ok := m[k].(string); ok {
			if n, ok := table[s]; ok {
				m[k] = n
			}
		}
	}
	deps, _ := out["dependencies"].([]any)
	for _, x := range deps {
		if m, ok := x.(map[string]any); ok {
			swap(m, "resource_id", ids)
			swap(m, "pinned_revision_id", revs)
		}
	}
	payload, _ := out["payload"].(map[string]any)
	if col, ok := payload["collection"].(map[string]any); ok {
		members, _ := col["members"].([]any)
		for _, x := range members {
			if m, ok := x.(map[string]any); ok {
				swap(m, "resource_id", ids)
			}
		}
	}
	if wf, ok := payload["workflow"].(map[string]any); ok {
		steps, _ := wf["steps"].([]any)
		for _, x := range steps {
			if m, ok := x.(map[string]any); ok {
				swap(m, "resource_id", ids)
			}
		}
	}
	return out, nil
}

// ImportItem is one resource written by a package import.
type ImportItem struct {
	// ResourceID is the local resource ID: preserved for install/update,
	// newly generated for copy.
	ResourceID string
	// Existing is the local resource being updated (install/update of a
	// resource that already exists), else nil.
	Existing *storage.Resource
	// ExpectedRevisionID must equal Existing's current revision.
	ExpectedRevisionID string
	Document           *Document
	Scope              string
	Trust              string
	ChangeReason       string
	// Details are added to the audit event (provenance summary).
	Details map[string]any
}

// ImportResult describes a written import item.
type ImportResult struct {
	MutationResult
	Created  bool      `json:"created"`
	Document *Document `json:"-"`
}

// scopeTarget maps a resource scope to its authorization scope (R-15).
func (s *Service) scopeTarget(ctx context.Context, q storage.Q, c Caller, scope string) (authorization.Scope, *string, error) {
	switch scope {
	case "personal":
		h, err := human(ctx, q, c.Subject)
		return authorization.Scope{Type: authorization.ScopeUser, ID: h}, nil, err
	case "local_shared":
		return authorization.Scope{Type: authorization.ScopeMachine, ID: c.Subject.MachineID}, nil, nil
	case "organization":
		ps, err := q.GetPolicyState(ctx)
		if err != nil {
			return authorization.Scope{}, nil, err
		}
		t := authorization.Scope{Type: authorization.ScopeOrganization, ID: "unenrolled"}
		if ps.OrganizationID != nil {
			return authorization.Scope{Type: authorization.ScopeOrganization, ID: *ps.OrganizationID}, ps.OrganizationID, nil
		}
		return t, nil, nil
	}
	return authorization.Scope{}, nil, invalidParam("scope")
}

// RequireCreate checks resource.create on the scope a new resource would
// be placed in.
func (s *Service) RequireCreate(ctx context.Context, q storage.Q, c Caller, scope string) error {
	t, _, err := s.scopeTarget(ctx, q, c, scope)
	if err != nil {
		return err
	}
	return s.require(ctx, q, c, authorization.Request{Permission: "resource.create", Scope: t})
}

// Require runs one authorization check (used by the package service).
func (s *Service) Require(ctx context.Context, q storage.Q, c Caller, r authorization.Request) error {
	return s.require(ctx, q, c, r)
}

// Readable reports whether the caller may read a resource.
func (s *Service) Readable(ctx context.Context, q storage.Q, c Caller, id string) bool {
	return s.readable(ctx, q, c, id).Allowed()
}

// Import writes one packaged resource inside the caller's transaction:
// either a new resource with the given ID or a new revision of an existing
// one (never overwriting history). The activation invariant of existing
// active resources is checked by the caller after every item of the package
// is written (CheckActivation), because internal dependencies may be written
// later in the same transaction.
func (s *Service) Import(ctx context.Context, tx *storage.Tx, c Caller, it ImportItem) (*ImportResult, error) {
	if err := reasonText(it.ChangeReason, "change_reason"); err != nil {
		return nil, err
	}
	d := it.Document
	if it.Existing == nil {
		target, orgID, err := s.scopeTarget(ctx, tx.Q, c, it.Scope)
		if err != nil {
			return nil, err
		}
		if err := s.require(ctx, tx.Q, c, authorization.Request{Permission: "resource.create", Scope: target}); err != nil {
			return nil, err
		}
		owner, err := human(ctx, tx.Q, c.Subject)
		if err != nil {
			return nil, err
		}
		prof, warns, err := BuildProfile(d, nil, it.Trust)
		if err != nil {
			return nil, err
		}
		res := &storage.Resource{ID: it.ResourceID, Type: d.Type, OwnerPrincipalID: owner, Scope: it.Scope, OrganizationID: orgID,
			LifecycleState: "draft", TrustLevel: it.Trust, CreatedBy: c.Subject.PrincipalID, UpdatedBy: c.Subject.PrincipalID}
		if err := tx.InsertResource(ctx, res); err != nil {
			return nil, err
		}
		rev, err := s.writeRevision(ctx, tx, c, res, nil, 1, d, prof, warns, it.ChangeReason)
		if err != nil {
			return nil, err
		}
		if err := tx.SetCurrentRevision(ctx, res.ID, rev.ID, nil, c.Subject.PrincipalID); err != nil {
			return nil, err
		}
		seq, err := s.change(ctx, tx, c, res.ID, "created")
		if err != nil {
			return nil, err
		}
		if err := s.audit(ctx, tx, c, EventImported, res.ID, s.importDetails(it, rev, prof, true)); err != nil {
			return nil, err
		}
		return &ImportResult{MutationResult: MutationResult{ResourceID: res.ID, RevisionID: rev.ID, RevisionSequence: 1,
			LifecycleState: "draft", TrustLevel: it.Trust, EffectiveTier: prof.EffectiveTier, ChangeSequence: seq,
			Warnings: nonNilWarnings(warns)}, Created: true, Document: d}, nil
	}
	res := it.Existing
	if err := s.require(ctx, tx.Q, c, authorization.Request{Permission: "resource.revise", ResourceID: res.ID}); err != nil {
		return nil, err
	}
	if res.CurrentRevisionID == nil || *res.CurrentRevisionID != it.ExpectedRevisionID {
		return nil, conflict(res.CurrentRevisionID)
	}
	if d.Type != res.Type {
		return nil, toWire(bad("$.resource.type", "cannot change from the resource's registered type"))
	}
	// Keep the local retrieval profile choices (tier, priority, matching,
	// triggers): the portable envelope does not carry them.
	prev, err := tx.GetRevision(ctx, *res.CurrentRevisionID)
	if err != nil {
		return nil, err
	}
	retrieval, err := keptRetrieval(prev, d)
	if err != nil {
		return nil, err
	}
	prof, warns, err := BuildProfile(d, retrieval, it.Trust)
	if err != nil {
		return nil, err
	}
	maxSeq, err := tx.MaxRevisionSequence(ctx, res.ID)
	if err != nil {
		return nil, err
	}
	rev, err := s.writeRevision(ctx, tx, c, res, res.CurrentRevisionID, maxSeq+1, d, prof, warns, it.ChangeReason)
	if err != nil {
		return nil, err
	}
	if err := tx.SetCurrentRevision(ctx, res.ID, rev.ID, &it.ExpectedRevisionID, c.Subject.PrincipalID); err != nil {
		return nil, err
	}
	if it.Trust != res.TrustLevel {
		if err := tx.SetTrustLevel(ctx, res.ID, it.Trust, c.Subject.PrincipalID); err != nil {
			return nil, err
		}
	}
	seq, err := s.change(ctx, tx, c, res.ID, "updated")
	if err != nil {
		return nil, err
	}
	det := s.importDetails(it, rev, prof, false)
	det["parent_revision_id"], det["previous_trust_level"] = it.ExpectedRevisionID, res.TrustLevel
	if err := s.audit(ctx, tx, c, EventImported, res.ID, det); err != nil {
		return nil, err
	}
	return &ImportResult{MutationResult: MutationResult{ResourceID: res.ID, RevisionID: rev.ID, RevisionSequence: rev.Sequence,
		LifecycleState: res.LifecycleState, TrustLevel: it.Trust, EffectiveTier: prof.EffectiveTier, ChangeSequence: seq,
		Warnings: nonNilWarnings(warns)}, Created: false, Document: d}, nil
}

func (s *Service) importDetails(it ImportItem, rev *storage.Revision, prof Profile, created bool) map[string]any {
	det := map[string]any{"revision_id": rev.ID, "revision_sequence": rev.Sequence, "resource_type": it.Document.Type,
		"trust_level": it.Trust, "content_hash": rev.ContentHash, "effective_tier": int64(prof.EffectiveTier), "created": created}
	for k, v := range it.Details {
		det[k] = v
	}
	return det
}

// keptRetrieval rebuilds the retrieval input from a previous revision's
// profile so an import update keeps the local retrieval choices.
func keptRetrieval(prev *storage.Revision, d *Document) (any, error) {
	if prev == nil {
		return nil, nil
	}
	var p Profile
	if err := json.Unmarshal([]byte(prev.RetrievalJSON), &p); err != nil {
		return nil, errs.Wrap(errs.SystemInternal, "stored retrieval profile is unreadable", err)
	}
	trig := make([]any, len(p.Triggers))
	for i, t := range p.Triggers {
		trig[i] = t
	}
	m := map[string]any{"triggers": trig}
	if p.Lexical != nil {
		b, _ := json.Marshal(p.Lexical)
		var lx any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&lx); err != nil {
			return nil, errs.Wrap(errs.SystemInternal, "", err)
		}
		m["lexical"] = lx
	}
	if p.ConflictGroup != "" {
		m["conflict_group"] = p.ConflictGroup
	}
	for k, ids := range map[string][]string{"conflicts_with": p.ConflictsWith, "supersedes": p.Supersedes} {
		if len(ids) > 0 {
			a := make([]any, len(ids))
			for i, id := range ids {
				a[i] = id
			}
			m[k] = a
		}
	}
	if d.Rule != nil {
		return m, nil
	}
	m["tier"], m["priority"] = json.Number(fmt.Sprint(p.Tier)), json.Number(fmt.Sprint(p.Priority))
	if p.UnknownContext != "" {
		m["unknown_context"] = p.UnknownContext
	}
	if p.Matching != nil {
		b, _ := json.Marshal(p.Matching)
		var mt any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&mt); err != nil {
			return nil, errs.Wrap(errs.SystemInternal, "", err)
		}
		m["matching"] = mt
	}
	return m, nil
}

// CheckActivation verifies the activation invariant for a document (required
// dependencies resolve, required static members are usable).
func (s *Service) CheckActivation(ctx context.Context, q storage.Q, c Caller, d *Document) error {
	return s.checkActivation(ctx, q, c, d)
}

// Activate moves a just-imported draft resource to active after checking
// resource.activate and the activation invariant.
func (s *Service) Activate(ctx context.Context, tx *storage.Tx, c Caller, id, revisionID string, d *Document) error {
	if err := s.require(ctx, tx.Q, c, authorization.Request{Permission: "resource.activate", ResourceID: id}); err != nil {
		return err
	}
	if err := s.checkActivation(ctx, tx.Q, c, d); err != nil {
		return err
	}
	if err := tx.SetLifecycleState(ctx, id, "active", &revisionID, c.Subject.PrincipalID); err != nil {
		return err
	}
	if _, err := s.change(ctx, tx, c, id, "updated"); err != nil {
		return err
	}
	return s.audit(ctx, tx, c, EventStateChanged, id, map[string]any{"from_state": "draft", "to_state": "active",
		"permission": "resource.activate", "revision_id": revisionID, "reason": "package import activation"})
}

// UsableState reports whether a lifecycle state satisfies dependencies.
func UsableState(state string) bool { return usableStates[state] }

// HumanScope is the caller's user scope (where resource.import and
// resource.list are checked).
func (s *Service) HumanScope(ctx context.Context, q storage.Q, c Caller) (authorization.Scope, error) {
	t, _, err := s.scopeTarget(ctx, q, c, "personal")
	return t, err
}

// Resolve resolves dependency declarations against local state for the caller.
func (s *Service) Resolve(ctx context.Context, q storage.Q, c Caller, deps []Dependency) []Resolution {
	return s.resolve(ctx, q, c, deps)
}

// Validator returns a validator for the currently advertised features.
func (s *Service) Validator() *Validator { return s.validator() }
