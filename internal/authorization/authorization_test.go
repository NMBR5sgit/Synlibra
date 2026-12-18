package authorization

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Tests run against a real SQLite database (no storage mocks). Section
// numbers refer to AUTHZ §17.

var ctx = context.Background()

type fakeRestrictions struct {
	mu    sync.Mutex
	block map[string]Outcome
	err   error
}

func (f *fakeRestrictions) set(perm string, o Outcome) {
	f.mu.Lock()
	f.block[perm] = o
	f.mu.Unlock()
}

func (f *fakeRestrictions) Evaluate(_ context.Context, _ storage.Q, _ *Context, p *Permission, _ *storage.Resource, _ Scope) (Outcome, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", "", f.err
	}
	return f.block[p.Name], "", nil
}

type fx struct {
	t                   *testing.T
	db                  *storage.DB
	clk                 *clock.Fake
	e                   *Engine
	restr               *fakeRestrictions
	sys, owner, machine string
	mu                  sync.Mutex
	denials             []Decision
}

func newFx(t *testing.T) *fx {
	t.Helper()
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	db, err := storage.Open(ctx, filepath.Join(t.TempDir(), "core.db"), storage.Options{Create: true, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f := &fx{t: t, db: db, clk: clk, sys: ids.New(), owner: ids.New(), machine: ids.New(), restr: &fakeRestrictions{block: map[string]Outcome{}}}
	f.tx(func(tx *storage.Tx) error {
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: f.sys, Type: "system", DisplayName: "core", Source: "system", Status: "active"}); err != nil {
			return err
		}
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: f.owner, Type: "local_user", DisplayName: "owner", Source: "local", Status: "active"}); err != nil {
			return err
		}
		if err := tx.InsertMachine(ctx, &storage.Machine{ID: f.machine, Fingerprint: ids.New(), Status: "active"}); err != nil {
			return err
		}
		if err := tx.SetSetting(ctx, storage.SettingAuthzGeneration, int64(1), nil); err != nil {
			return err
		}
		_, err := EnsureOwnerAuthority(ctx, tx, f.owner, f.sys)
		return err
	})
	f.e = New(Options{Clock: clk, SystemPrincipalID: f.sys, LocalMachineID: f.machine, Restrictions: f.restr,
		OnDecision: func(d Decision) { f.mu.Lock(); f.denials = append(f.denials, d); f.mu.Unlock() }})
	return f
}

func (f *fx) tx(fn func(tx *storage.Tx) error) {
	f.t.Helper()
	if err := f.db.WithTx(ctx, fn); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fx) q() storage.Q { return f.db.Read() }

func (f *fx) sub(p string) Subject { return Subject{PrincipalID: p, MachineID: f.machine} }

func (f *fx) agentSub(p, inst string) Subject {
	return Subject{PrincipalID: p, AgentInstanceID: inst, MachineID: f.machine}
}

func (f *fx) principal(typ, source string) string {
	id := ids.New()
	f.tx(func(tx *storage.Tx) error {
		return tx.InsertPrincipal(ctx, &storage.Principal{ID: id, Type: typ, DisplayName: typ, Source: source, Status: "active"})
	})
	return id
}

func (f *fx) user() string { return f.principal("local_user", "local") }

func (f *fx) agent(user string, level int) (string, string) {
	p, inst := f.principal("agent", "local"), ids.New()
	f.tx(func(tx *storage.Tx) error {
		return tx.InsertAgentInstance(ctx, &storage.AgentInstance{ID: inst, PrincipalID: p, UserPrincipalID: user, MachineID: f.machine,
			AgentType: "test", AgentName: "agent", AdapterVersion: "1.0.0", CoreAPIVersion: "1.0", CapabilityLevel: level, Status: "active"})
	})
	return p, inst
}

func (f *fx) res(owner, scope, state string, org *string) string {
	id := ids.New()
	r := &storage.Resource{ID: id, Type: "standing_rule", OwnerPrincipalID: owner, Scope: scope, OrganizationID: org,
		LifecycleState: state, TrustLevel: "locally_trusted", CreatedBy: owner, UpdatedBy: owner}
	if state == "deleted" {
		x := clock.Format(f.clk.Now())
		r.DeletedAt = &x
	}
	f.tx(func(tx *storage.Tx) error { return tx.InsertResource(ctx, r) })
	return id
}

type gopt struct {
	scopeType, scopeID, resID, source string
	expires                           *time.Time
	authority, grantedBy              string
}

func (f *fx) grant(holder, perm string, o gopt) string {
	id := ids.New()
	g := &storage.Grant{ID: id, PrincipalID: holder, Permission: perm, ScopeType: o.scopeType, GrantSource: o.source}
	if g.GrantSource == "" {
		g.GrantSource = "local"
	}
	if o.resID != "" {
		g.ScopeType, g.ResourceID = ScopeResource, &o.resID
	}
	if o.scopeID != "" {
		g.ScopeID = &o.scopeID
	}
	if o.expires != nil {
		x := clock.Format(*o.expires)
		g.ExpiresAt = &x
	}
	if o.authority != "" {
		g.AuthorityGrantID = &o.authority
	}
	by := f.owner
	if o.grantedBy != "" {
		by = o.grantedBy
	}
	g.GrantedBy = &by
	f.tx(func(tx *storage.Tx) error { return tx.InsertGrant(ctx, g) })
	return id
}

func (f *fx) orgMode(org string) {
	f.tx(func(tx *storage.Tx) error {
		ps, err := tx.GetPolicyState(ctx)
		if err != nil {
			return err
		}
		ps.OrganizationID = &org
		ps.ActiveSequence++
		ps.PolicyGeneration++
		if err := tx.PutPolicyState(ctx, ps); err != nil {
			return err
		}
		enr := ids.New()
		return tx.UpdateMachineEnrollment(ctx, f.machine, "active", &org, &enr)
	})
}

func (f *fx) az(s Subject, r Request) Decision { return f.e.Authorize(ctx, f.q(), s, r) }

func expect(t *testing.T, d Decision, o Outcome, reason string) {
	t.Helper()
	if d.Outcome != o || (reason != "*" && d.Reason != reason) {
		t.Fatalf("want %s/%s, got %s/%s", o, reason, d.Outcome, d.Reason)
	}
}

func read(id string) Request { return Request{Permission: "resource.read", ResourceID: id} }

// §17.2 default deny; owner baseline; ownership is not permission (§18.4).
func TestDefaultDenyAndOwnerBaseline(t *testing.T) {
	f := newFx(t)
	u := f.user()
	r := f.res(f.owner, "local_shared", "draft", nil)
	mine := f.res(u, "personal", "draft", nil)
	expect(t, f.az(f.sub(u), read(r)), Deny, ReasonPermissionDenied)
	// Owning a resource grants nothing by itself.
	expect(t, f.az(f.sub(u), read(mine)), Deny, ReasonPermissionDenied)
	expect(t, f.az(f.sub(u), Request{Permission: "resource.create", Scope: Scope{Type: ScopeMachine, ID: f.machine}}), Deny, ReasonPermissionDenied)
	d := f.az(f.sub(f.owner), read(r))
	expect(t, d, Allow, "")
	if d.GrantSource != "system" || d.GrantID == "" {
		t.Fatalf("owner baseline should come from a system grant: %+v", d)
	}
	// The owner's global baseline never reaches organization scope (§6.3).
	org := "org-1"
	orgRes := f.res(f.owner, "organization", "draft", &org)
	expect(t, f.az(f.sub(f.owner), read(orgRes)), Deny, "*")
	// EnsureOwnerAuthority is idempotent and does not resurrect revoked grants.
	gs, _ := f.q().ListGrants(ctx, storage.GrantFilter{PrincipalIDs: []string{f.owner}, Permission: "resource.export"})
	f.tx(func(tx *storage.Tx) error { _, err := tx.RevokeGrant(ctx, gs[0].ID, f.sys, "test"); return err })
	f.tx(func(tx *storage.Tx) error {
		n, err := EnsureOwnerAuthority(ctx, tx, f.owner, f.sys)
		if n != 0 {
			t.Errorf("re-created %d owner grants", n)
		}
		return err
	})
	expect(t, f.az(f.sub(f.owner), Request{Permission: "resource.export", ResourceID: r}), Deny, ReasonPermissionDenied)
}

// §17.1 authentication.
func TestAuthentication(t *testing.T) {
	f := newFx(t)
	r := f.res(f.owner, "local_shared", "draft", nil)
	u := f.user()
	f.grant(u, "resource.read", gopt{resID: r})
	ap, ai := f.agent(u, 1)
	ap2, ai2 := f.agent(u, 1) // a second agent of the same human
	f.grant(ap, "resource.read", gopt{resID: r})
	f.grant(ap2, "resource.read", gopt{resID: r})
	other := f.user()
	op, oi := f.agent(other, 1)
	disabled := f.user()
	f.tx(func(tx *storage.Tx) error { return tx.SetPrincipalStatus(ctx, disabled, "disabled") })
	group := f.principal("group", "local")
	fakeSys := f.principal("system", "system")

	expect(t, f.az(f.sub(u), read(r)), Allow, "")
	expect(t, f.az(f.agentSub(ap, ai), read(r)), Allow, "")
	expect(t, f.az(f.agentSub(ap2, ai2), read(r)), Allow, "")
	cases := []struct {
		name   string
		s      Subject
		reason string
	}{
		{"no identity", Subject{}, ReasonIdentityRequired},
		{"no machine", Subject{PrincipalID: u}, ReasonIdentityRequired},
		{"spoofed principal id", f.sub(ids.New()), ReasonIdentityInvalid},
		{"disabled principal", f.sub(disabled), ReasonPrincipalRevoked},
		{"group acting directly", f.sub(group), ReasonIdentityInvalid},
		{"forged system principal", f.sub(fakeSys), ReasonIdentityInvalid},
		{"foreign machine", Subject{PrincipalID: u, MachineID: ids.New()}, ReasonMachineRevoked},
		{"agent without instance", f.sub(ap), ReasonAgentUnregistered},
		{"unknown instance", f.agentSub(ap, ids.New()), ReasonAgentUnregistered},
		{"instance of another agent", f.agentSub(ap, oi), ReasonAgentUnregistered},
		{"instance claimed by its human", f.agentSub(u, ai), ReasonAgentUnregistered},
	}
	for _, c := range cases {
		expect(t, f.az(c.s, read(r)), IdentityInvalid, c.reason)
	}
	_ = op
	// Revoked agent instance; the sibling instance is unaffected (§12.3).
	f.tx(func(tx *storage.Tx) error { return tx.UpdateAgentInstance(ctx, ai, "revoked", 1, nil) })
	expect(t, f.az(f.agentSub(ap, ai), read(r)), IdentityInvalid, ReasonAgentRevoked)
	expect(t, f.az(f.agentSub(ap2, ai2), read(r)), Allow, "")
	// The agent's human disabled: the agent loses access too.
	f.tx(func(tx *storage.Tx) error { return tx.SetPrincipalStatus(ctx, u, "disabled") })
	expect(t, f.az(f.agentSub(ap2, ai2), read(r)), IdentityInvalid, ReasonPrincipalRevoked)
	// Revoked machine.
	f.tx(func(tx *storage.Tx) error { return tx.UpdateMachineEnrollment(ctx, f.machine, "revoked", nil, nil) })
	expect(t, f.az(f.sub(f.owner), read(r)), IdentityInvalid, ReasonMachineRevoked)
}

// §17.2 invalid permission names; no wildcards (§5.3).
func TestUnknownPermissionAndNoWildcards(t *testing.T) {
	f := newFx(t)
	r := f.res(f.owner, "local_shared", "draft", nil)
	for _, p := range []string{"resource.*", "*", "resource.fly", "", "RESOURCE.READ"} {
		expect(t, f.az(f.sub(f.owner), Request{Permission: p, ResourceID: r}), Deny, ReasonPermissionUnknown)
	}
	// A stored wildcard grant (written directly) authorizes nothing.
	u := f.user()
	f.grant(u, "resource.*", gopt{resID: r})
	expect(t, f.az(f.sub(u), read(r)), Deny, ReasonPermissionDenied)
	_, err := f.e.Grant(ctx, nil, f.sub(f.owner), GrantSpec{PrincipalID: u, Permission: "resource.*", ResourceID: r}, "")
	if errs.CodeOf(err) != errs.APIInvalidRequest {
		t.Fatalf("unknown permission grant: %v", err)
	}
}

// §17.2 resource-specific grants and scopes.
func TestScopes(t *testing.T) {
	f := newFx(t)
	a, b := f.user(), f.user()
	aPersonal := f.res(a, "personal", "draft", nil)
	bPersonal := f.res(b, "personal", "draft", nil)
	shared1 := f.res(f.owner, "local_shared", "draft", nil)
	shared2 := f.res(f.owner, "local_shared", "draft", nil)

	// Resource-specific.
	f.grant(a, "resource.read", gopt{resID: shared1})
	expect(t, f.az(f.sub(a), read(shared1)), Allow, "")
	expect(t, f.az(f.sub(a), read(shared2)), Deny, ReasonScopeMismatch)
	// User scope: matches only the authenticated user's own context.
	f.grant(b, "resource.read", gopt{scopeType: ScopeUser, scopeID: b})
	expect(t, f.az(f.sub(b), read(bPersonal)), Allow, "")
	expect(t, f.az(f.sub(b), read(aPersonal)), Deny, ReasonScopeMismatch)
	// A user-scope grant naming someone else never matches the holder.
	f.grant(a, "resource.revise", gopt{scopeType: ScopeUser, scopeID: b})
	expect(t, f.az(f.sub(a), Request{Permission: "resource.revise", ResourceID: bPersonal}), Deny, ReasonScopeMismatch)
	// Machine scope.
	f.grant(b, "resource.list", gopt{scopeType: ScopeMachine, scopeID: f.machine})
	expect(t, f.az(f.sub(b), Request{Permission: "resource.list", Scope: Scope{Type: ScopeMachine, ID: f.machine}}), Allow, "")
	f.grant(a, "resource.list", gopt{scopeType: ScopeMachine, scopeID: ids.New()})
	expect(t, f.az(f.sub(a), Request{Permission: "resource.list", Scope: Scope{Type: ScopeMachine, ID: f.machine}}), Deny, ReasonScopeMismatch)
	// Agent scope: the grant names the agent principal.
	ap, ai := f.agent(a, 1)
	f.grant(ap, "resource.list", gopt{scopeType: ScopeAgent, scopeID: ap})
	expect(t, f.az(f.agentSub(ap, ai), Request{Permission: "resource.list", Scope: Scope{Type: ScopeAgent, ID: ap}}), Allow, "")
	expect(t, f.az(f.sub(a), Request{Permission: "resource.list", Scope: Scope{Type: ScopeAgent, ID: ap}}), Deny, ReasonScopeMismatch)
	// An agent acts in its human's user scope.
	f.grant(ap, "resource.read", gopt{scopeType: ScopeUser, scopeID: a})
	expect(t, f.az(f.agentSub(ap, ai), read(aPersonal)), Allow, "")
	// Local global grants are not valid (§6.3).
	f.grant(a, "resource.export", gopt{scopeType: ScopeGlobal})
	expect(t, f.az(f.sub(a), Request{Permission: "resource.export", ResourceID: shared1}), Deny, ReasonScopeMismatch)
	// Invalid scope requests fail safe.
	expect(t, f.az(f.sub(f.owner), Request{Permission: "resource.list", Scope: Scope{Type: "galaxy", ID: "x"}}), EvaluationError, ReasonEvaluationFailed)
	expect(t, f.az(f.sub(f.owner), Request{Permission: "resource.list", Scope: Scope{Type: ScopeGlobal, ID: "x"}}), EvaluationError, ReasonEvaluationFailed)
	expect(t, f.az(f.sub(f.owner), Request{Permission: "resource.list", ResourceID: shared1}), EvaluationError, ReasonEvaluationFailed)
}

// §17.2 team / organization / global scope; §17.3 authority.
func TestOrganizationalAuthority(t *testing.T) {
	f := newFx(t)
	const org = "org-acme"
	u := f.user()
	team := f.principal("group", "organization")
	f.tx(func(tx *storage.Tx) error { return tx.AddMembership(ctx, team, u, f.owner) })
	orgRes := f.res(f.owner, "organization", "draft", ptr(org))
	local := f.res(f.owner, "local_shared", "draft", nil)
	teamScope := Scope{Type: ScopeTeam, ID: team}
	orgScope := Scope{Type: ScopeOrganization, ID: org}

	f.grant(team, "resource.list", gopt{scopeType: ScopeTeam, scopeID: team, source: "organization"})
	f.grant(u, "resource.read", gopt{scopeType: ScopeOrganization, scopeID: org, source: "organization"})
	f.grant(u, "resource.revise", gopt{resID: orgRes}) // local grant on an org resource
	f.grant(u, "resource.revise", gopt{resID: local})
	f.grant(u, "resource.read", gopt{scopeType: ScopeGlobal, source: "organization"})

	// Standalone: no teams, no organization scope, org grants inert.
	expect(t, f.az(f.sub(u), Request{Permission: "resource.list", Scope: teamScope}), Deny, "*")
	expect(t, f.az(f.sub(u), read(orgRes)), Deny, ReasonStateUnavailable)
	expect(t, f.az(f.sub(u), Request{Permission: "resource.revise", ResourceID: local}), Allow, "") // local grant in standalone
	expect(t, f.az(f.sub(u), read(local)), Deny, ReasonScopeMismatch)                               // org global grant inert

	f.orgMode(org)
	expect(t, f.az(f.sub(u), Request{Permission: "resource.list", Scope: teamScope}), Allow, "")
	expect(t, f.az(f.sub(u), read(orgRes)), Allow, "")
	expect(t, f.az(f.sub(u), Request{Permission: "resource.list", Scope: orgScope}), Deny, ReasonScopeMismatch) // team grant does not widen to org
	expect(t, f.az(f.sub(u), read(local)), Allow, "")                                                           // org-issued global grant now valid
	// Organization-owned resource protected from local changes (§7.3).
	expect(t, f.az(f.sub(u), Request{Permission: "resource.revise", ResourceID: orgRes}), PolicyBlocked, ReasonPolicyBlocked)
	// Local resources are not treated as organization-owned.
	expect(t, f.az(f.sub(u), Request{Permission: "resource.revise", ResourceID: local}), Allow, "")
	// Local team membership of a local group never yields team scope.
	lg := f.principal("group", "local")
	f.tx(func(tx *storage.Tx) error { return tx.AddMembership(ctx, lg, u, f.owner) })
	f.grant(lg, "resource.export", gopt{scopeType: ScopeTeam, scopeID: lg})
	expect(t, f.az(f.sub(u), Request{Permission: "resource.export", Scope: Scope{Type: ScopeTeam, ID: lg}}), Deny, ReasonScopeMismatch)
	// A local delegation cannot create organizational authority (§9.5).
	var err error
	f.db.WithTx(ctx, func(tx *storage.Tx) error {
		_, err = f.e.Grant(ctx, tx, f.sub(f.owner), GrantSpec{PrincipalID: u, Permission: "resource.list", Scope: orgScope}, "")
		return err
	})
	if c := errs.CodeOf(err); c != errs.PermissionDenied && c != errs.PermissionScopeDenied {
		t.Fatalf("org-scope local delegation: %v", err)
	}
	if gs, _ := f.q().ListGrants(ctx, storage.GrantFilter{PrincipalIDs: []string{u}, Permission: "resource.list"}); len(gs) != 0 {
		t.Fatalf("org-scope local delegation created %d grants", len(gs))
	}
}

// §17.3 mandatory restrictions, equal-authority conflicts, fail-safe.
func TestMandatoryRestrictions(t *testing.T) {
	f := newFx(t)
	r := f.res(f.owner, "local_shared", "draft", nil)
	del := Request{Permission: "resource.delete", ResourceID: r}
	expect(t, f.az(f.sub(f.owner), del), Allow, "")
	f.restr.set("resource.delete", PolicyBlocked)
	expect(t, f.az(f.sub(f.owner), del), PolicyBlocked, ReasonPolicyBlocked) // even the owner's system grant
	f.restr.set("resource.delete", Conflict)
	expect(t, f.az(f.sub(f.owner), del), Conflict, ReasonConflict)
	f.restr.set("resource.delete", "")
	f.restr.mu.Lock()
	f.restr.err = errors.New("policy store unreadable")
	f.restr.mu.Unlock()
	expect(t, f.az(f.sub(f.owner), del), EvaluationError, ReasonStateUnavailable)
	expect(t, f.az(f.sub(f.owner), read(r)), EvaluationError, ReasonStateUnavailable)
}

// §17.2 expired / revoked grants; §17.6 cache never outlives either.
func TestExpiredAndRevokedGrants(t *testing.T) {
	f := newFx(t)
	u := f.user()
	r := f.res(f.owner, "local_shared", "draft", nil)
	exp := f.clk.Now().Add(time.Hour)
	f.grant(u, "resource.read", gopt{resID: r, expires: &exp})
	expect(t, f.az(f.sub(u), read(r)), Allow, "")
	if d := f.az(f.sub(u), read(r)); !d.Cached || !d.Allowed() {
		t.Fatalf("second identical read should be a cache hit: %+v", d)
	}
	f.clk.Advance(time.Hour) // expiry is exclusive
	expect(t, f.az(f.sub(u), read(r)), Deny, ReasonGrantExpired)

	g := f.grant(u, "resource.revise", gopt{resID: r})
	rev := Request{Permission: "resource.revise", ResourceID: r}
	expect(t, f.az(f.sub(u), rev), Allow, "")
	expect(t, f.az(f.sub(u), rev), Allow, "")
	f.tx(func(tx *storage.Tx) error { _, err := f.e.Revoke(ctx, tx, f.sub(f.owner), g, "test", ""); return err })
	d := f.az(f.sub(u), rev)
	expect(t, d, Deny, ReasonPermissionDenied)
	if d.Cached {
		t.Fatal("revocation served from cache")
	}
}

// §11.2 step 12: lifecycle state is checked, and never disclosed to callers
// without a grant.
func TestLifecycleState(t *testing.T) {
	f := newFx(t)
	u := f.user()
	gone := f.res(f.owner, "local_shared", "deleted", nil)
	expect(t, f.az(f.sub(f.owner), read(gone)), ResourceUnavailable, ReasonResourceUnavailable)
	expect(t, f.az(f.sub(f.owner), Request{Permission: "resource.restore", ResourceID: gone}), Allow, "")
	expect(t, f.az(f.sub(u), read(gone)), Deny, ReasonPermissionDenied) // no state leak
	live := f.res(f.owner, "local_shared", "draft", nil)
	expect(t, f.az(f.sub(f.owner), Request{Permission: "resource.restore", ResourceID: live}), ResourceUnavailable, ReasonResourceUnavailable)
	expect(t, f.az(f.sub(f.owner), read(ids.New())), ResourceUnavailable, ReasonResourceNotFound)
	// The system principal is still subject to lifecycle checks.
	expect(t, f.az(f.sub(f.sys), read(gone)), ResourceUnavailable, ReasonResourceUnavailable)
	expect(t, f.az(f.sub(f.sys), read(live)), Allow, ReasonSystem)
}

func (f *fx) grantVia(actor Subject, g GrantSpec) (*storage.Grant, error) {
	var out *storage.Grant
	err := f.db.WithTx(ctx, func(tx *storage.Tx) error {
		var err error
		out, err = f.e.Grant(ctx, tx, actor, g, "corr-1")
		return err
	})
	return out, err
}

func reasonOf(err error) string {
	if e := errs.As(err); e != nil && e.Details != nil {
		s, _ := e.Details["reason_code"].(string)
		return s
	}
	return ""
}

// §17.4 delegation.
func TestDelegation(t *testing.T) {
	f := newFx(t)
	b, c := f.user(), f.user()
	r1 := f.res(f.owner, "local_shared", "draft", nil)
	r2 := f.res(f.owner, "local_shared", "draft", nil)
	owner := f.sub(f.owner)

	// Authorized delegation by the owner.
	gRead, err := f.grantVia(owner, GrantSpec{PrincipalID: b, Permission: "resource.read", ResourceID: r1})
	if err != nil {
		t.Fatal(err)
	}
	if gRead.GrantedBy == nil || *gRead.GrantedBy != f.owner || gRead.AuthorityGrantID == nil || gRead.GrantSource != "local" {
		t.Fatalf("delegated grant must record grantor and authority: %+v", gRead)
	}
	expect(t, f.az(f.sub(b), read(r1)), Allow, "")
	// B holds read but not manage_permissions.
	if _, err := f.grantVia(f.sub(b), GrantSpec{PrincipalID: c, Permission: "resource.read", ResourceID: r1}); errs.CodeOf(err) != errs.PermissionDenied {
		t.Fatalf("delegation without manage permission: %v", err)
	}
	exp := f.clk.Now().Add(time.Hour)
	if _, err := f.grantVia(owner, GrantSpec{PrincipalID: b, Permission: "resource.manage_permissions", ResourceID: r1, ExpiresAt: &exp}); err != nil {
		t.Fatal(err)
	}
	// Unavailable permission (B lacks resource.delete).
	if _, err := f.grantVia(f.sub(b), GrantSpec{PrincipalID: c, Permission: "resource.delete", ResourceID: r1}); reasonOf(err) != ReasonDelegationDenied {
		t.Fatalf("delegation of unavailable permission: %v", err)
	}
	// Outside caller scope (r2).
	if _, err := f.grantVia(f.sub(b), GrantSpec{PrincipalID: c, Permission: "resource.read", ResourceID: r2}); err == nil {
		t.Fatal("delegation outside caller scope succeeded")
	}
	// Self-delegation.
	if _, err := f.grantVia(f.sub(b), GrantSpec{PrincipalID: b, Permission: "resource.read", ResourceID: r1}); reasonOf(err) != ReasonDelegationDenied {
		t.Fatalf("self-delegation: %v", err)
	}
	// B -> C read is fine (B's read has no expiry).
	gC, err := f.grantVia(f.sub(b), GrantSpec{PrincipalID: c, Permission: "resource.read", ResourceID: r1})
	if err != nil {
		t.Fatal(err)
	}
	if *gC.AuthorityGrantID != gRead.ID {
		t.Fatalf("authority must be B's own read grant")
	}
	expect(t, f.az(f.sub(c), read(r1)), Allow, "")
	// Excessive duration: B's manage_permissions expires in 1h.
	if _, err := f.grantVia(f.sub(b), GrantSpec{PrincipalID: c, Permission: "resource.manage_permissions", ResourceID: r1}); reasonOf(err) != ReasonDelegationDenied {
		t.Fatalf("unbounded delegation of expiring authority: %v", err)
	}
	long := f.clk.Now().Add(2 * time.Hour)
	if _, err := f.grantVia(f.sub(b), GrantSpec{PrincipalID: c, Permission: "resource.manage_permissions", ResourceID: r1, ExpiresAt: &long}); reasonOf(err) != ReasonDelegationDenied {
		t.Fatalf("over-long delegation: %v", err)
	}
	short := f.clk.Now().Add(30 * time.Minute)
	if _, err := f.grantVia(f.sub(b), GrantSpec{PrincipalID: c, Permission: "resource.manage_permissions", ResourceID: r1, ExpiresAt: &short}); err != nil {
		t.Fatalf("bounded delegation: %v", err)
	}
	past := f.clk.Now().Add(-time.Minute)
	if _, err := f.grantVia(owner, GrantSpec{PrincipalID: c, Permission: "resource.read", ResourceID: r2, ExpiresAt: &past}); errs.CodeOf(err) != errs.APIInvalidRequest {
		t.Fatalf("expired-at-creation grant: %v", err)
	}
	// Protected permissions cannot be delegated by ordinary principals.
	if _, err := f.grantVia(owner, GrantSpec{PrincipalID: c, Permission: "backup.restore", Scope: Scope{Type: ScopeMachine, ID: f.machine}}); reasonOf(err) != ReasonDelegationDenied {
		t.Fatalf("protected delegation: %v", err)
	}
	// Local delegation cannot produce global scope.
	if _, err := f.grantVia(owner, GrantSpec{PrincipalID: c, Permission: "resource.list", Scope: Scope{Type: ScopeGlobal}}); reasonOf(err) != ReasonDelegationDenied {
		t.Fatalf("global delegation: %v", err)
	}
	// Organizational restriction against delegation.
	f.restr.set("resource.manage_permissions", PolicyBlocked)
	if _, err := f.grantVia(owner, GrantSpec{PrincipalID: c, Permission: "resource.revise", ResourceID: r2}); reasonOf(err) != ReasonPolicyBlocked {
		t.Fatalf("delegation under restriction: %v", err)
	}
	f.restr.set("resource.manage_permissions", "")
	// Delegation after the delegator's grant was revoked.
	f.tx(func(tx *storage.Tx) error { _, err := f.e.Revoke(ctx, tx, owner, gRead.ID, "test", ""); return err })
	if _, err := f.grantVia(f.sub(b), GrantSpec{PrincipalID: c, Permission: "resource.read", ResourceID: r1}); reasonOf(err) != ReasonDelegationDenied {
		t.Fatalf("delegation after revocation: %v", err)
	}
	// Revoking the authority revoked the derived grant (cascade, §9.3).
	got, _ := f.q().GetGrant(ctx, gC.ID)
	if got.RevokedAt == nil || got.RevocationReason == nil || *got.RevocationReason != "authority_revoked" {
		t.Fatalf("derived grant not revoked: %+v", got)
	}
	expect(t, f.az(f.sub(c), read(r1)), Deny, ReasonPermissionDenied)
	// Denials were reported for audit.
	f.mu.Lock()
	n := len(f.denials)
	f.mu.Unlock()
	if n == 0 {
		t.Fatal("no delegation denials reported")
	}
}

// Delegated grants are invalid whenever any ancestor is invalid, even if
// the cascade did not run (defence in depth, §9.3).
func TestDelegationChainValidation(t *testing.T) {
	f := newFx(t)
	b, c := f.user(), f.user()
	r := f.res(f.owner, "local_shared", "draft", nil)
	parent := f.grant(b, "resource.read", gopt{resID: r})
	f.grant(c, "resource.read", gopt{resID: r, authority: parent, grantedBy: b})
	expect(t, f.az(f.sub(c), read(r)), Allow, "")
	f.tx(func(tx *storage.Tx) error { _, err := tx.RevokeGrant(ctx, parent, f.owner, "direct"); return err })
	expect(t, f.az(f.sub(c), read(r)), Deny, ReasonPermissionDenied)
	// Grantor disabled invalidates its delegations.
	p2 := f.grant(b, "resource.revise", gopt{resID: r})
	f.grant(c, "resource.revise", gopt{resID: r, authority: p2, grantedBy: b})
	rev := Request{Permission: "resource.revise", ResourceID: r}
	expect(t, f.az(f.sub(c), rev), Allow, "")
	f.tx(func(tx *storage.Tx) error { return tx.SetPrincipalStatus(ctx, b, "disabled") })
	expect(t, f.az(f.sub(c), rev), Deny, ReasonPermissionDenied)
	// Expired ancestor.
	d := f.user()
	exp := f.clk.Now().Add(time.Minute)
	p3 := f.grant(f.owner, "resource.archive", gopt{resID: r, expires: &exp})
	f.grant(d, "resource.archive", gopt{resID: r, authority: p3})
	arc := Request{Permission: "resource.archive", ResourceID: r}
	expect(t, f.az(f.sub(d), arc), Allow, "")
	f.clk.Advance(2 * time.Minute)
	expect(t, f.az(f.sub(d), arc), Deny, ReasonPermissionDenied) // cache bounded by ancestor expiry
}

// §17.5 capability.
func TestCapability(t *testing.T) {
	f := newFx(t)
	u := f.user()
	r := f.res(f.owner, "local_shared", "draft", nil)
	a1, i1 := f.agent(u, 1)
	a2, i2 := f.agent(u, 2)
	a3, i3 := f.agent(u, 3)
	for _, a := range []string{a1, a2, a3} {
		f.grant(a, "resource.read", gopt{resID: r})
	}
	f.grant(u, "resource.read", gopt{resID: r})
	at := func(level int) Request {
		return Request{Permission: "resource.read", ResourceID: r, RequiredCapability: level}
	}
	expect(t, f.az(f.agentSub(a1, i1), at(0)), Allow, "")
	expect(t, f.az(f.agentSub(a1, i1), at(2)), CapabilityInsufficient, ReasonCapabilityInsufficent)
	expect(t, f.az(f.agentSub(a2, i2), at(2)), Allow, "")
	expect(t, f.az(f.agentSub(a2, i2), at(3)), CapabilityInsufficient, ReasonCapabilityInsufficent)
	expect(t, f.az(f.agentSub(a3, i3), at(3)), Allow, "")
	// A direct caller cannot claim enforcement behaviour.
	expect(t, f.az(f.sub(u), at(2)), CapabilityInsufficient, ReasonCapabilityInsufficent)
	// The agent cannot raise its own capability (no agent.manage).
	expect(t, f.az(f.agentSub(a1, i1), Request{Permission: "agent.manage", Scope: Scope{Type: ScopeAgent, ID: a1}}), Deny, "*")
	// Adapter capability reduction takes effect immediately (cache included).
	expect(t, f.az(f.agentSub(a3, i3), at(3)), Allow, "")
	f.tx(func(tx *storage.Tx) error { return tx.UpdateAgentInstance(ctx, i3, "active", 1, nil) })
	expect(t, f.az(f.agentSub(a3, i3), at(3)), CapabilityInsufficient, ReasonCapabilityInsufficent)
	// Capability does not substitute for permission.
	a4, i4 := f.agent(u, 3)
	expect(t, f.az(f.agentSub(a4, i4), at(0)), Deny, ReasonPermissionDenied)
}

// §17.6 cache invalidation by every kind of change.
func TestCacheInvalidation(t *testing.T) {
	f := newFx(t)
	r := f.res(f.owner, "local_shared", "draft", nil)
	u := f.user()
	f.grant(u, "resource.read", gopt{resID: r})
	ap, ai := f.agent(u, 1)
	f.grant(ap, "resource.read", gopt{resID: r})
	warm := func(s Subject) {
		t.Helper()
		expect(t, f.az(s, read(r)), Allow, "")
		if d := f.az(s, read(r)); !d.Cached {
			t.Fatal("expected cache hit")
		}
	}
	// Agent revocation.
	warm(f.agentSub(ap, ai))
	f.tx(func(tx *storage.Tx) error { return tx.UpdateAgentInstance(ctx, ai, "revoked", 1, nil) })
	expect(t, f.az(f.agentSub(ap, ai), read(r)), IdentityInvalid, ReasonAgentRevoked)
	// Principal revocation.
	warm(f.sub(u))
	f.tx(func(tx *storage.Tx) error { return tx.SetPrincipalStatus(ctx, u, "revoked") })
	expect(t, f.az(f.sub(u), read(r)), IdentityInvalid, ReasonPrincipalRevoked)
	// Membership change.
	v := f.user()
	g := f.principal("group", "local")
	f.grant(g, "resource.read", gopt{resID: r})
	expect(t, f.az(f.sub(v), read(r)), Deny, ReasonPermissionDenied)
	f.tx(func(tx *storage.Tx) error { return tx.AddMembership(ctx, g, v, f.owner) })
	expect(t, f.az(f.sub(v), read(r)), Allow, "")
	f.tx(func(tx *storage.Tx) error { _, err := tx.RemoveMembership(ctx, g, v); return err })
	expect(t, f.az(f.sub(v), read(r)), Deny, ReasonPermissionDenied)
	// Resource creation invalidates a cached "not found".
	// Policy activation.
	warm(f.sub(f.owner))
	_, before := f.e.Snapshot()
	f.orgMode("org-x")
	d := f.az(f.sub(f.owner), read(r))
	if d.Cached || !d.Allowed() {
		t.Fatalf("policy activation must force re-evaluation: %+v", d)
	}
	if _, after := f.e.Snapshot(); after != before {
		t.Fatalf("cache hit after policy activation")
	}
	// Machine revocation.
	warm(f.sub(f.owner))
	f.tx(func(tx *storage.Tx) error { return tx.UpdateMachineEnrollment(ctx, f.machine, "revoked", nil, nil) })
	expect(t, f.az(f.sub(f.owner), read(r)), IdentityInvalid, ReasonMachineRevoked)
}

func TestSensitiveNeverCachedAndCreationInvalidates(t *testing.T) {
	f := newFx(t)
	r := f.res(f.owner, "local_shared", "draft", nil)
	del := Request{Permission: "resource.delete", ResourceID: r}
	f.az(f.sub(f.owner), del)
	if d := f.az(f.sub(f.owner), del); d.Cached {
		t.Fatal("sensitive permission served from cache")
	}
	id := ids.New()
	expect(t, f.az(f.sub(f.owner), read(id)), ResourceUnavailable, ReasonResourceNotFound)
	f.tx(func(tx *storage.Tx) error {
		return tx.InsertResource(ctx, &storage.Resource{ID: id, Type: "note", OwnerPrincipalID: f.owner, Scope: "local_shared",
			LifecycleState: "draft", TrustLevel: "untrusted", CreatedBy: f.owner, UpdatedBy: f.owner})
	})
	expect(t, f.az(f.sub(f.owner), read(id)), Allow, "")
}

// §17.6 cache / database unavailable: fail safe, never allow.
func TestFailSafe(t *testing.T) {
	f := newFx(t)
	r := f.res(f.owner, "local_shared", "draft", nil)
	// No generation counter: decisions are still correct but never cached.
	f.tx(func(tx *storage.Tx) error { return tx.SetSetting(ctx, storage.SettingAuthzGeneration, int64(0), nil) })
	f.az(f.sub(f.owner), read(r))
	if d := f.az(f.sub(f.owner), read(r)); d.Cached || !d.Allowed() {
		t.Fatalf("no-generation decision: %+v", d)
	}
	f.e.Purge()
	f.db.Close()
	d := f.az(f.sub(f.owner), read(r))
	expect(t, d, EvaluationError, ReasonStateUnavailable)
	if _, err := f.e.Require(ctx, f.q(), f.sub(f.owner), read(r)); errs.CodeOf(err) != errs.PermissionDenied {
		t.Fatalf("database unavailable must deny: %v", err)
	}
}

// Wire mapping (R-08, R-09).
func TestRequireWireErrors(t *testing.T) {
	f := newFx(t)
	u := f.user()
	readable := f.res(f.owner, "local_shared", "draft", nil)
	hidden := f.res(f.owner, "local_shared", "draft", nil)
	q := f.res(f.owner, "local_shared", "quarantined", nil)
	f.grant(u, "resource.read", gopt{resID: readable})
	f.grant(u, "resource.read", gopt{resID: q})
	check := func(r Request, code errs.Code, reason string) {
		t.Helper()
		_, err := f.e.Require(ctx, f.q(), f.sub(u), r)
		if errs.CodeOf(err) != code || reasonOf(err) != reason {
			t.Fatalf("%+v: want %s/%s, got %v (%s/%s)", r, code, reason, err, errs.CodeOf(err), reasonOf(err))
		}
	}
	check(Request{Permission: "resource.delete", ResourceID: readable}, errs.PermissionDenied, ReasonPermissionDenied)
	// Unreadable and nonexistent are indistinguishable.
	check(Request{Permission: "resource.delete", ResourceID: hidden}, errs.ResourceNotFound, ReasonResourceNotFound)
	check(read(hidden), errs.ResourceNotFound, ReasonResourceNotFound)
	check(read(ids.New()), errs.ResourceNotFound, ReasonResourceNotFound)
	check(read(q), errs.ResourceQuarantined, ReasonResourceUnavailable)
	check(Request{Permission: "resource.list", Scope: Scope{Type: ScopeMachine, ID: f.machine}}, errs.PermissionDenied, ReasonPermissionDenied)
	f.grant(u, "resource.list", gopt{scopeType: ScopeUser, scopeID: u})
	check(Request{Permission: "resource.list", Scope: Scope{Type: ScopeMachine, ID: f.machine}}, errs.PermissionScopeDenied, ReasonScopeMismatch)
	ap, ai := f.agent(u, 1)
	f.tx(func(tx *storage.Tx) error { return tx.UpdateAgentInstance(ctx, ai, "revoked", 1, nil) })
	if _, err := f.e.Require(ctx, f.q(), f.agentSub(ap, ai), read(readable)); errs.CodeOf(err) != errs.APIAgentRevoked {
		t.Fatalf("revoked agent: %v", err)
	}
	if _, err := f.e.Require(ctx, f.q(), f.sub(ids.New()), read(readable)); errs.CodeOf(err) != errs.APIAuthenticationFailed {
		t.Fatalf("spoofed principal: %v", err)
	}
}

// §17.7 audit.
func TestAuditRecords(t *testing.T) {
	f := newFx(t)
	b := f.user()
	r := f.res(f.owner, "local_shared", "draft", nil)
	g, err := f.grantVia(f.sub(f.owner), GrantSpec{PrincipalID: b, Permission: "resource.read", ResourceID: r})
	if err != nil {
		t.Fatal(err)
	}
	f.tx(func(tx *storage.Tx) error {
		_, err := f.e.Revoke(ctx, tx, f.sub(f.owner), g.ID, "no longer needed", "corr-2")
		return err
	})
	evs, err := f.q().AuditEvents(ctx, storage.AuditFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var created, revoked *storage.AuditEvent
	for _, e := range evs {
		switch {
		case e.EventType == EventGrantCreated && e.TargetID != nil && *e.TargetID == g.ID:
			created = e
		case e.EventType == EventGrantRevoked:
			revoked = e
		}
		for k := range e.Details {
			for _, bad := range []string{"password", "secret", "token", "content", "prompt", "key"} {
				if strings.Contains(strings.ToLower(k), bad) {
					t.Errorf("audit detail key %q", k)
				}
			}
		}
	}
	if created == nil || created.Result != "success" || created.Details["recipient_principal_id"] != b ||
		created.Details["authority_grant_id"] == nil || created.CorrelationID == nil || *created.CorrelationID != "corr-1" {
		t.Fatalf("grant creation audit: %+v", created)
	}
	if revoked == nil || *revoked.TargetID != g.ID || revoked.Details["holder_principal_id"] != b {
		t.Fatalf("revocation audit: %+v", revoked)
	}
	if n, err := f.q().VerifyAuditChain(ctx); err != nil || n != 0 { // n = first broken sequence
		t.Fatalf("audit chain: %d %v", n, err)
	}
	// Denials are reported with identifiers only.
	f.e.Require(ctx, f.q(), f.sub(b), read(r))
	f.mu.Lock()
	last := f.denials[len(f.denials)-1]
	f.mu.Unlock()
	ev := AuditEvent(last, EventDenied)
	if ev.Result != "denied" || ev.ReasonCode == nil || *ev.ReasonCode != ReasonPermissionDenied || *ev.ActorPrincipalID != b {
		t.Fatalf("denial audit event: %+v", ev)
	}
	// A spoofed identity's denial is storable: claimed IDs never land in
	// the foreign-key actor columns.
	spoof := f.az(Subject{PrincipalID: ids.New(), AgentInstanceID: ids.New(), MachineID: ids.New()}, read(r))
	sev := AuditEvent(spoof, EventDenied)
	if sev.ActorPrincipalID != nil || sev.MachineID != nil || sev.AgentInstanceID != nil || sev.Details["claimed_principal_id"] == nil {
		t.Fatalf("spoofed denial event: %+v", sev)
	}
	f.tx(func(tx *storage.Tx) error { return tx.AppendAudit(ctx, sev) })
}

// §17.7 audit failure prevents protected success.
func TestAuditFailurePreventsGrant(t *testing.T) {
	f := newFx(t)
	b := f.user()
	r := f.res(f.owner, "local_shared", "draft", nil)
	err := f.db.WithTx(ctx, func(tx *storage.Tx) error {
		_, err := f.e.Grant(ctx, tx, f.sub(f.owner), GrantSpec{PrincipalID: b, Permission: "resource.read", ResourceID: r}, strings.Repeat("x", 200))
		return err
	})
	if err == nil {
		t.Fatal("grant succeeded although its audit record could not be written")
	}
	gs, _ := f.q().ListGrants(ctx, storage.GrantFilter{PrincipalIDs: []string{b}, IncludeRevoked: true})
	if len(gs) != 0 {
		t.Fatalf("grant persisted without audit: %d", len(gs))
	}
	expect(t, f.az(f.sub(b), read(r)), Deny, ReasonPermissionDenied)
}

// §17.8: no operation succeeds on a permission revoked before its check.
func TestConcurrentRevocation(t *testing.T) {
	f := newFx(t)
	u := f.user()
	r := f.res(f.owner, "local_shared", "draft", nil)
	g := f.grant(u, "resource.read", gopt{resID: r})
	var revoked atomic.Bool
	var violations, allowed atomic.Int64
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				was := revoked.Load()
				d := f.az(f.sub(u), read(r))
				if d.Allowed() {
					allowed.Add(1)
					if was {
						violations.Add(1)
					}
				}
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	f.tx(func(tx *storage.Tx) error { _, err := f.e.Revoke(ctx, tx, f.sub(f.owner), g, "race", ""); return err })
	revoked.Store(true)
	time.Sleep(50 * time.Millisecond)
	close(stop)
	wg.Wait()
	if violations.Load() != 0 {
		t.Fatalf("%d authorizations succeeded after revocation committed", violations.Load())
	}
	if allowed.Load() == 0 {
		t.Fatal("no successful authorizations before revocation (test did not exercise the race)")
	}
}

// §17.8 two simultaneous permission changes both apply, serialized.
func TestConcurrentGrants(t *testing.T) {
	f := newFx(t)
	r := f.res(f.owner, "local_shared", "draft", nil)
	users := []string{f.user(), f.user(), f.user(), f.user()}
	var wg sync.WaitGroup
	errc := make(chan error, len(users))
	for _, u := range users {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			_, err := f.grantVia(f.sub(f.owner), GrantSpec{PrincipalID: u, Permission: "resource.read", ResourceID: r})
			errc <- err
		}(u)
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range users {
		expect(t, f.az(f.sub(u), read(r)), Allow, "")
	}
}

func TestRegistry(t *testing.T) {
	for _, n := range Names() {
		if strings.Contains(n, "*") || Lookup(n) == nil || Lookup(n).MinCapability < 1 {
			t.Fatalf("bad registry entry %q", n)
		}
	}
	for _, n := range []string{"backup.restore", "policy.sync"} {
		if !Lookup(n).Protected {
			t.Fatalf("%s must be protected", n)
		}
	}
}
