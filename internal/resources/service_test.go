package resources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Service tests run against a real SQLite database and the real
// authorization engine (no mocks).

var ctx = context.Background()

type env struct {
	t                   *testing.T
	db                  *storage.DB
	clk                 *clock.Fake
	svc                 *Service
	sys, owner, machine string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	db, err := storage.Open(ctx, filepath.Join(t.TempDir(), "core.db"), storage.Options{Create: true, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e := &env{t: t, db: db, clk: clk, sys: ids.New(), owner: ids.New(), machine: ids.New()}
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
	e.svc = NewService(az, func() []string { return []string{"resource.lifecycle"} })
	return e
}

func (e *env) tx(fn func(tx *storage.Tx) error) {
	e.t.Helper()
	if err := e.db.WithTx(ctx, fn); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) caller(p string) Caller {
	return Caller{Subject: authorization.Subject{PrincipalID: p, MachineID: e.machine}, CorrelationID: ids.New()}
}

func (e *env) user() string {
	id := ids.New()
	e.tx(func(tx *storage.Tx) error {
		return tx.InsertPrincipal(ctx, &storage.Principal{ID: id, Type: "local_user", DisplayName: "u", Source: "local", Status: "active"})
	})
	return id
}

// agent registers an agent for user and grants its principal perms on the
// user's scope.
func (e *env) agent(user string, perms ...string) Caller {
	p, inst := ids.New(), ids.New()
	e.tx(func(tx *storage.Tx) error {
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: p, Type: "agent", DisplayName: "a", Source: "local", Status: "active"}); err != nil {
			return err
		}
		if err := tx.InsertAgentInstance(ctx, &storage.AgentInstance{ID: inst, PrincipalID: p, UserPrincipalID: user, MachineID: e.machine,
			AgentType: "test", AgentName: "agent", AdapterVersion: "1.0.0", CoreAPIVersion: "1.0", CapabilityLevel: 2, Status: "active"}); err != nil {
			return err
		}
		for _, perm := range perms {
			if err := e.grantIn(tx, p, perm, authorization.ScopeUser, user); err != nil {
				return err
			}
		}
		return nil
	})
	return Caller{Subject: authorization.Subject{PrincipalID: p, AgentInstanceID: inst, MachineID: e.machine}}
}

func (e *env) grantIn(tx *storage.Tx, holder, perm, scopeType, scopeID string) error {
	by := e.owner
	g := &storage.Grant{ID: ids.New(), PrincipalID: holder, Permission: perm, ScopeType: scopeType, GrantSource: "local", GrantedBy: &by}
	if scopeID != "" {
		g.ScopeID = &scopeID
	}
	if err := tx.InsertGrant(ctx, g); err != nil {
		return err
	}
	gen, _, err := tx.Generations(ctx)
	if err != nil {
		return err
	}
	return tx.SetSetting(ctx, storage.SettingAuthzGeneration, gen+1, nil)
}

func code(err error) errs.Code {
	var e *errs.E
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func wantCode(t *testing.T, err error, c errs.Code) {
	t.Helper()
	if code(err) != c {
		t.Fatalf("want %s, got %v", c, err)
	}
}

func (e *env) create(c Caller, doc, state string, retrieval string) (*MutationResult, error) {
	var res *MutationResult
	err := e.db.WithTx(ctx, func(tx *storage.Tx) error {
		in := CreateInput{Document: tree(e.t, doc), ExpectedScope: "personal", ChangeReason: "test", InitialState: state}
		if retrieval != "" {
			in.Retrieval = tree(e.t, retrieval)
		}
		var err error
		res, err = e.svc.Create(ctx, tx, c, in)
		return err
	})
	return res, err
}

func (e *env) mustCreate(c Caller, doc, state string) *MutationResult {
	e.t.Helper()
	r, err := e.create(c, doc, state, "")
	if err != nil {
		e.t.Fatalf("create: %v", err)
	}
	return r
}

func (e *env) update(c Caller, id, expected, doc string) (*MutationResult, error) {
	var res *MutationResult
	err := e.db.WithTx(ctx, func(tx *storage.Tx) error {
		var err error
		res, err = e.svc.Update(ctx, tx, c, UpdateInput{ResourceID: id, ExpectedRevisionID: expected, Document: tree(e.t, doc), ChangeReason: "edit"})
		return err
	})
	return res, err
}

func (e *env) setState(c Caller, id, expected, state string) (*MutationResult, error) {
	var res *MutationResult
	err := e.db.WithTx(ctx, func(tx *storage.Tx) error {
		var err error
		res, err = e.svc.SetState(ctx, tx, c, SetStateInput{ResourceID: id, ExpectedRevisionID: expected, NewState: state, Reason: "test"})
		return err
	})
	var rj *RejectedTransition
	if errors.As(err, &rj) {
		if aerr := e.svc.AuditRejected(ctx, e.db, c, rj); aerr != nil {
			e.t.Fatal(aerr)
		}
	}
	return res, err
}

func factDoc(name string) string { return docText("fact", name, sample("fact"), `[]`, `[]`) }

func TestCreateGetUpdateRevisions(t *testing.T) {
	e := newEnv(t)
	own := e.caller(e.owner)
	r := e.mustCreate(own, factDoc("Timeout"), "")
	if r.LifecycleState != "draft" || r.TrustLevel != "locally_trusted" || r.RevisionSequence != 1 || r.ChangeSequence == 0 {
		t.Fatalf("create result %+v", r)
	}
	g, err := e.svc.Get(ctx, e.db.Read(), own, r.ResourceID, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	meta := g.Content.Value["resource"].(map[string]any)
	if meta["id"] != r.ResourceID || meta["revision_id"] != r.RevisionID || meta["revision_sequence"] != int64(1) || g.Resource.Name != "Timeout" {
		t.Fatalf("managed fields not injected: %+v", meta)
	}
	rev, _ := e.db.Read().GetRevision(ctx, r.RevisionID)
	sum := sha256.Sum256([]byte(*rev.ContentJSON))
	if rev.ContentHash != hex.EncodeToString(sum[:]) || strings.Contains(*rev.ContentJSON, r.ResourceID) {
		t.Fatal("stored content must be the canonical authored document hashed by content_hash")
	}

	// Stale expected revision: conflict naming the current revision.
	_, err = e.update(own, r.ResourceID, ids.New(), factDoc("Timeout v2"))
	wantCode(t, err, errs.ResourceRevisionConflict)
	var we *errs.E
	errors.As(err, &we)
	if we.Details["current_revision_id"] != r.RevisionID {
		t.Fatalf("conflict details %v", we.Details)
	}
	u, err := e.update(own, r.ResourceID, r.RevisionID, factDoc("Timeout v2"))
	if err != nil || u.RevisionSequence != 2 || u.RevisionID == r.RevisionID {
		t.Fatalf("update: %+v %v", u, err)
	}
	// Type change is invalid content.
	_, err = e.update(own, r.ResourceID, u.RevisionID, docText("document", "D", sample("document"), `[]`, `[]`))
	wantCode(t, err, errs.ResourceInvalidContent)

	old, err := e.svc.GetRevision(ctx, e.db.Read(), own, r.ResourceID, r.RevisionID, true)
	if err != nil || old.Revision.IsCurrent || old.Resource.Name != "Timeout" || old.Revision.Sequence != 1 {
		t.Fatalf("historical revision: %+v %v", old, err)
	}
	cur, _ := e.svc.Get(ctx, e.db.Read(), own, r.ResourceID, nil, false)
	if cur.Resource.Name != "Timeout v2" || cur.Content != nil || cur.Resource.RevisionSequence != 2 {
		t.Fatalf("current: %+v", cur)
	}
	_, err = e.svc.GetRevision(ctx, e.db.Read(), own, r.ResourceID, ids.New(), false)
	wantCode(t, err, errs.ResourceRevisionNotFound)

	// Another user learns nothing.
	other := e.caller(e.user())
	_, err = e.svc.Get(ctx, e.db.Read(), other, r.ResourceID, nil, true)
	wantCode(t, err, errs.ResourceNotFound)
	_, err = e.update(other, r.ResourceID, u.RevisionID, factDoc("hijack"))
	wantCode(t, err, errs.ResourceNotFound)
	_, err = e.setState(other, r.ResourceID, u.RevisionID, "deleted")
	wantCode(t, err, errs.ResourceNotFound)
}

func TestLifecycleTransitions(t *testing.T) {
	e := newEnv(t)
	own := e.caller(e.owner)
	r := e.mustCreate(own, factDoc("Life"), "")
	rev := r.RevisionID
	step := func(state string) {
		t.Helper()
		m, err := e.setState(own, r.ResourceID, rev, state)
		if err != nil || m.LifecycleState != state {
			t.Fatalf("-> %s: %+v %v", state, m, err)
		}
	}
	step("active")
	// Same-state and invalid transitions are rejected and audited.
	_, err := e.setState(own, r.ResourceID, rev, "active")
	wantCode(t, err, errs.ResourceInvalidState)
	_, err = e.setState(own, r.ResourceID, rev, "draft")
	wantCode(t, err, errs.ResourceInvalidState)
	evs, err := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 100, EventTypes: []string{EventInvalidRejected}})
	if err != nil || len(evs) != 2 || evs[0].Result != "denied" {
		t.Fatalf("rejections must be audited: %d %v", len(evs), err)
	}
	_, err = e.setState(own, r.ResourceID, ids.New(), "inactive")
	wantCode(t, err, errs.ResourceRevisionConflict)
	step("deprecated")
	step("inactive")
	step("archived")
	_, err = e.setState(own, r.ResourceID, rev, "active")
	wantCode(t, err, errs.ResourceInvalidState)
	step("inactive")
	step("quarantined")
	// Quarantined content is not readable.
	_, err = e.svc.Get(ctx, e.db.Read(), own, r.ResourceID, nil, true)
	wantCode(t, err, errs.ResourceQuarantined)
	_, err = e.setState(own, r.ResourceID, rev, "active")
	wantCode(t, err, errs.ResourceQuarantined)
	step("inactive")
	step("deleted")
	step("inactive")
	evs, _ = e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 100, EventTypes: []string{EventStateChanged}})
	if len(evs) != 9 {
		t.Fatalf("state changes audited: %d", len(evs))
	}
}

func TestSensitiveTransitionsNeedTheirOwnPermission(t *testing.T) {
	e := newEnv(t)
	ag := e.agent(e.owner, "resource.create", "resource.read", "resource.revise", "resource.activate", "resource.deactivate")
	r := e.mustCreate(ag, factDoc("Agent fact"), "active")
	if r.TrustLevel != "untrusted" || r.LifecycleState != "active" {
		t.Fatalf("agent create %+v", r)
	}
	if _, err := e.setState(ag, r.ResourceID, r.RevisionID, "inactive"); err != nil {
		t.Fatal(err)
	}
	for _, st := range []string{"quarantined", "deleted", "archived"} {
		_, err := e.setState(ag, r.ResourceID, r.RevisionID, st)
		wantCode(t, err, errs.PermissionDenied)
	}
}

func TestAgentContentCannotSelfElevate(t *testing.T) {
	e := newEnv(t)
	ag := e.agent(e.owner, "resource.create", "resource.read", "resource.revise")
	tier1 := docText("standing_rule", "Mandatory", strings.ReplaceAll(samplePayloads["standing_rule"], "%TIER%", "1"), `[]`, `[]`)
	r, err := e.create(ag, tier1, "", "")
	if err != nil || r.EffectiveTier != 2 || len(r.Warnings) != 1 {
		t.Fatalf("agent tier 1: %+v %v", r, err)
	}
	idx, _ := e.db.Read().GetIndex(ctx, r.ResourceID)
	if idx.Tier != 2 {
		t.Fatalf("index tier %d", idx.Tier)
	}
	// The owner editing directly vouches for the content.
	own := e.caller(e.owner)
	u, err := e.update(own, r.ResourceID, r.RevisionID, tier1)
	if err != nil || u.TrustLevel != "locally_trusted" || u.EffectiveTier != 1 {
		t.Fatalf("owner revision: %+v %v", u, err)
	}
	// An agent rewrite drops trust again.
	a, err := e.update(ag, r.ResourceID, u.RevisionID, tier1)
	if err != nil || a.TrustLevel != "untrusted" || a.EffectiveTier != 2 {
		t.Fatalf("agent revision: %+v %v", a, err)
	}
	// Agent without create permission.
	none := e.agent(e.owner)
	_, err = e.create(none, factDoc("x"), "", "")
	wantCode(t, err, errs.PermissionDenied)
}

// TestApprovalMakesAgentRuleFull mirrors the Standing Rules Database approval
// queue (R-27): an agent's rule is a proposal (draft, untrusted, Tier 2); an
// agent activating content is never approval; a person activating it approves
// it, so it becomes a full rule at its declared tier. Trust changes re-derive
// the indexed tier in both directions.
func TestApprovalMakesAgentRuleFull(t *testing.T) {
	e := newEnv(t)
	tier1 := docText("standing_rule", "Proposed", strings.ReplaceAll(samplePayloads["standing_rule"], "%TIER%", "1"), `[]`, `[]`)
	indexTier := func(id string) int {
		t.Helper()
		idx, err := e.db.Read().GetIndex(ctx, id)
		if err != nil || idx == nil {
			t.Fatalf("index %v", err)
		}
		return idx.Tier
	}
	ag := e.agent(e.owner, "resource.create", "resource.read", "resource.revise", "resource.activate", "resource.deactivate")
	// Agent self-activation is not approval.
	self := e.mustCreate(ag, tier1, "active")
	if self.TrustLevel != "untrusted" || self.EffectiveTier != 2 || indexTier(self.ResourceID) != 2 {
		t.Fatalf("agent self-activation elevated: %+v", self)
	}
	// A proposal: draft, untrusted, Tier 2.
	p := e.mustCreate(ag, tier1, "")
	if p.LifecycleState != "draft" || p.TrustLevel != "untrusted" || indexTier(p.ResourceID) != 2 {
		t.Fatalf("proposal %+v", p)
	}
	// The person approves it.
	own := e.caller(e.owner)
	a, err := e.setState(own, p.ResourceID, p.RevisionID, "active")
	if err != nil || a.TrustLevel != "locally_trusted" || a.EffectiveTier != 1 || indexTier(p.ResourceID) != 1 {
		t.Fatalf("approval: %+v %v", a, err)
	}
	evs, _ := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 10, EventTypes: []string{EventTrustChanged}, TargetID: &p.ResourceID})
	if len(evs) != 1 || evs[0].Details["reason"] != "approved" || evs[0].Details["new_trust_level"] != "locally_trusted" {
		t.Fatalf("approval not audited as a trust change: %+v", evs)
	}
	// Lowering trust demotes the indexed tier; raising it restores Tier 1.
	tc := func(trust string) *MutationResult {
		t.Helper()
		var r *MutationResult
		e.tx(func(tx *storage.Tx) error {
			var err error
			r, err = e.svc.TrustChange(ctx, tx, own, TrustChangeInput{ResourceID: p.ResourceID, ExpectedRevisionID: p.RevisionID, NewTrust: trust, Reason: "review"})
			return err
		})
		return r
	}
	if r := tc("untrusted"); r.EffectiveTier != 2 || indexTier(p.ResourceID) != 2 {
		t.Fatalf("trust lowered but tier kept: %+v", r)
	}
	if r := tc("locally_trusted"); r.EffectiveTier != 1 || indexTier(p.ResourceID) != 1 {
		t.Fatalf("trust raised but tier not restored: %+v", r)
	}
	// Reactivation is not approval: deliberately lowered trust stays lowered.
	tc("untrusted")
	if _, err := e.setState(own, p.ResourceID, p.RevisionID, "inactive"); err != nil {
		t.Fatal(err)
	}
	if r, err := e.setState(own, p.ResourceID, p.RevisionID, "active"); err != nil || r.TrustLevel != "untrusted" || indexTier(p.ResourceID) != 2 {
		t.Fatalf("reactivation re-trusted content: %+v %v", r, err)
	}
}

func depDoc(name, target, constraint string, required bool) string {
	req := "false"
	if required {
		req = "true"
	}
	return docText("fact", name, sample("fact"),
		`[{"resource_id":"`+target+`","version_constraint":"`+constraint+`","required":`+req+`,"pinned_revision_id":null}]`, `[]`)
}

func TestDependencies(t *testing.T) {
	e := newEnv(t)
	own := e.caller(e.owner)
	a := e.mustCreate(own, factDoc("A"), "")
	// Required dependency on a draft target: allowed in draft, not active.
	_, err := e.create(own, depDoc("B", a.ResourceID, "^1.0.0", true), "active", "")
	wantCode(t, err, errs.ResourceDependencyFailure)
	b := e.mustCreate(own, depDoc("B", a.ResourceID, "^1.0.0", true), "")
	res, err := e.svc.ResolveDependencies(ctx, e.db.Read(), own, b.ResourceID, nil)
	if err != nil || res.Status != "unresolved" || res.Dependencies[0].Status != StatusUnavailable {
		t.Fatalf("resolve draft target: %+v %v", res, err)
	}
	if _, err := e.setState(own, a.ResourceID, a.RevisionID, "active"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.setState(own, b.ResourceID, b.RevisionID, "active"); err != nil {
		t.Fatalf("activate with resolved deps: %v", err)
	}
	res, _ = e.svc.ResolveDependencies(ctx, e.db.Read(), own, b.ResourceID, nil)
	if res.Status != "resolved" || *res.Dependencies[0].ResolvedRevisionID != a.RevisionID {
		t.Fatalf("resolved: %+v", res)
	}
	// Version constraint mismatch.
	c := e.mustCreate(own, depDoc("C", a.ResourceID, "^2.0.0", false), "")
	res, _ = e.svc.ResolveDependencies(ctx, e.db.Read(), own, c.ResourceID, nil)
	if res.Status != "resolved_with_missing_optional" || res.Dependencies[0].Status != StatusVersionMismatch {
		t.Fatalf("version mismatch: %+v", res)
	}
	// Self-dependency and cycles.
	_, err = e.update(own, a.ResourceID, a.RevisionID, depDoc("A", a.ResourceID, "*", false))
	wantCode(t, err, errs.ResourceDependencyCycle)
	_, err = e.update(own, a.ResourceID, a.RevisionID, depDoc("A", b.ResourceID, "*", false))
	wantCode(t, err, errs.ResourceDependencyCycle)
	// A dependency the caller cannot read is reported as missing.
	other := e.caller(e.user())
	hidden := e.mustCreate(e.caller(e.owner), factDoc("Hidden"), "active")
	e.tx(func(tx *storage.Tx) error {
		return e.grantIn(tx, other.Subject.PrincipalID, "resource.create", authorization.ScopeUser, other.Subject.PrincipalID)
	})
	e.tx(func(tx *storage.Tx) error {
		return e.grantIn(tx, other.Subject.PrincipalID, "resource.read", authorization.ScopeUser, other.Subject.PrincipalID)
	})
	d := e.mustCreate(other, depDoc("D", hidden.ResourceID, "*", true), "")
	res, err = e.svc.ResolveDependencies(ctx, e.db.Read(), other, d.ResourceID, nil)
	if err != nil || res.Dependencies[0].Status != StatusMissing {
		t.Fatalf("unreadable dependency: %+v %v", res, err)
	}
	// Missing attachment blob.
	sha := strings.Repeat("cd", 32)
	att := docText("fact", "Att", sample("fact"), `[]`,
		`[{"name":"a.bin","path":"blobs/sha256/cd/cd/`+sha+`","sha256":"`+sha+`","size":3,"media_type":"application/octet-stream","required":true}]`)
	_, err = e.create(own, att, "", "")
	wantCode(t, err, errs.ResourceDependencyFailure)
}

func TestStaticCollectionActivation(t *testing.T) {
	e := newEnv(t)
	own := e.caller(e.owner)
	m := e.mustCreate(own, factDoc("Member"), "")
	coll := docText("collection", "Coll", `{"collection":{"mode":"static","description":"",
		"members":[{"resource_id":"`+m.ResourceID+`","required":true}],"query":null}}`, `[]`, `[]`)
	_, err := e.create(own, coll, "active", "")
	wantCode(t, err, errs.ResourceDependencyFailure)
	c := e.mustCreate(own, coll, "")
	if _, err := e.setState(own, m.ResourceID, m.RevisionID, "active"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.setState(own, c.ResourceID, c.RevisionID, "active"); err != nil {
		t.Fatalf("activate collection: %v", err)
	}
	// A collection that contains itself is a cycle.
	self := strings.Replace(coll, m.ResourceID, c.ResourceID, 1)
	_, err = e.update(own, c.ResourceID, c.RevisionID, self)
	wantCode(t, err, errs.ResourceDependencyCycle)
}

func TestListPaginationAndFiltering(t *testing.T) {
	e := newEnv(t)
	own := e.caller(e.owner)
	names := []string{"echo", "Alpha", "delta", "Charlie", "bravo"}
	for _, n := range names {
		e.mustCreate(own, factDoc(n), "")
	}
	e.mustCreate(own, docText("document", "Doc", sample("document"), `[]`, `[]`), "active")
	var got []string
	var token *string
	f := ListFilters{ResourceTypes: []string{"fact"}}
	for pages := 0; pages < 10; pages++ {
		l, err := e.svc.List(ctx, e.db.Read(), own, f, 2, token, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range l.Resources {
			got = append(got, s.Name)
		}
		if l.ContinuationToken == nil {
			break
		}
		token = l.ContinuationToken
	}
	if strings.Join(got, ",") != "Alpha,bravo,Charlie,delta,echo" {
		t.Fatalf("pagination order: %v", got)
	}
	// Tokens are bound to their filters and cannot be forged.
	l, _ := e.svc.List(ctx, e.db.Read(), own, f, 2, nil, "")
	_, err := e.svc.List(ctx, e.db.Read(), own, ListFilters{}, 2, l.ContinuationToken, "")
	wantCode(t, err, errs.APIInvalidRequest)
	forged := "eyJ2IjoxfQ"
	_, err = e.svc.List(ctx, e.db.Read(), own, f, 2, &forged, "")
	wantCode(t, err, errs.APIInvalidRequest)
	act, _ := e.svc.List(ctx, e.db.Read(), own, ListFilters{LifecycleStates: []string{"active"}}, 10, nil, "")
	if len(act.Resources) != 1 || act.Resources[0].Type != "document" {
		t.Fatalf("state filter: %+v", act.Resources)
	}
	_, err = e.svc.List(ctx, e.db.Read(), own, f, MaxPageSize+1, nil, "")
	wantCode(t, err, errs.APIInvalidRequest)
	// Another user: needs resource.list, then sees nothing of the owner's.
	other := e.user()
	_, err = e.svc.List(ctx, e.db.Read(), e.caller(other), ListFilters{}, 10, nil, "")
	wantCode(t, err, errs.PermissionDenied)
	e.tx(func(tx *storage.Tx) error {
		return e.grantIn(tx, other, "resource.list", authorization.ScopeUser, other)
	})
	ol, err := e.svc.List(ctx, e.db.Read(), e.caller(other), ListFilters{}, 10, nil, "")
	if err != nil || len(ol.Resources) != 0 {
		t.Fatalf("other user list: %+v %v", ol, err)
	}
}

func TestIdempotencyRecords(t *testing.T) {
	e := newEnv(t)
	e.tx(func(tx *storage.Tx) error {
		return tx.PutIdempotency(ctx, e.owner, "resource.create", "key-0123456789abcdef", strings.Repeat("1", 64), `{"ok":true}`)
	})
	r, err := e.db.Read().GetIdempotency(ctx, e.owner, "resource.create", "key-0123456789abcdef", e.clk.Now())
	if err != nil || r == nil || r.RequestHash != strings.Repeat("1", 64) {
		t.Fatalf("get: %+v %v", r, err)
	}
	if r, _ := e.db.Read().GetIdempotency(ctx, e.owner, "resource.create", "key-0123456789abcdef", e.clk.Now().Add(storage.IdempotencyRetention)); r != nil {
		t.Fatal("expired record must not be returned")
	}
	// After expiry the key can be stored again (expired row purged).
	e.clk.Advance(storage.IdempotencyRetention + time.Second)
	e.tx(func(tx *storage.Tx) error {
		return tx.PutIdempotency(ctx, e.owner, "resource.create", "key-0123456789abcdef", strings.Repeat("2", 64), `{}`)
	})
}

type fixedQuota struct{ limit int64 }

func (q fixedQuota) StorageLimit(context.Context, storage.Q) (int64, error) { return q.limit, nil }

// TestStorageQuota is R-28: an organization storage cap rejects a local write
// that would pass it, counts only local content, and lifting the cap restores
// writes. Reads and existing content are never affected.
func TestStorageQuota(t *testing.T) {
	e := newEnv(t)
	own := e.caller(e.owner)
	first := e.mustCreate(own, factDoc("First"), "")
	used, err := e.db.Read().LocalStorageBytes(ctx)
	if err != nil || used <= 0 {
		t.Fatalf("usage: %d %v", used, err)
	}
	// A cap with room for exactly what exists: the next write is refused.
	e.svc.WithQuota(fixedQuota{limit: used + 10})
	_, err = e.create(own, factDoc("Second"), "", "")
	wantCode(t, err, errs.StorageQuotaExceeded)
	if _, err := e.update(own, first.ResourceID, first.RevisionID, factDoc("First v2")); errs.CodeOf(err) != errs.StorageQuotaExceeded {
		t.Fatalf("revision must be refused too: %v", err)
	}
	if _, err := e.svc.Get(ctx, e.db.Read(), own, first.ResourceID, nil, true); err != nil {
		t.Fatalf("reads stay available: %v", err)
	}
	// No cap (0) and a generous cap both allow the write.
	e.svc.WithQuota(fixedQuota{limit: 0})
	e.mustCreate(own, factDoc("Third"), "")
	e.svc.WithQuota(fixedQuota{limit: used * 100})
	e.mustCreate(own, factDoc("Fourth"), "")
}
