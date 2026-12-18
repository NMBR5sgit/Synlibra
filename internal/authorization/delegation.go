package authorization

import (
	"context"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// GrantSpec describes a grant to create by delegation (AUTHZ §9).
type GrantSpec struct {
	PrincipalID string
	Permission  string
	// ResourceID makes a resource-specific grant; otherwise Scope applies.
	ResourceID string
	Scope      Scope
	ExpiresAt  *time.Time
}

// Event types recorded by this package.
const (
	EventGrantCreated = "authorization.grant.created"
	EventGrantRevoked = "authorization.grant.revoked"
	EventDenied       = "authorization.denied"
)

func (e *Engine) report(d Decision) {
	if e.o.OnDecision != nil {
		e.o.OnDecision(d)
	}
}

// delegationDenied reports and returns a delegation refusal.
func (e *Engine) delegationDenied(s Subject, perm, resourceID string, scope Scope, reason, msg string) error {
	e.report(Decision{Outcome: Deny, Reason: reason, Permission: perm, ResourceID: resourceID, Scope: scope,
		PrincipalID: s.PrincipalID, AgentInstanceID: s.AgentInstanceID, MachineID: s.MachineID})
	code := errs.PermissionDenied
	if reason == ReasonScopeMismatch {
		code = errs.PermissionScopeDenied
	}
	return errs.New(code, msg).WithDetails(map[string]any{"reason_code": reason})
}

// Grant creates a delegated grant on behalf of actor inside tx. The actor
// needs the management permission for the target and must itself hold the
// delegated permission there; the new grant records the actor's grant as its
// authority, so revoking that authority invalidates it (§9.3). The grant and
// its audit record commit together or not at all.
func (e *Engine) Grant(ctx context.Context, tx *storage.Tx, actor Subject, g GrantSpec, correlationID string) (*storage.Grant, error) {
	perm := Lookup(g.Permission)
	if perm == nil {
		return nil, errs.New(errs.APIInvalidRequest, "unknown permission").WithDetails(map[string]any{"reason_code": ReasonPermissionUnknown})
	}
	target := g.Scope
	if g.ResourceID != "" {
		if !perm.ResourceTargeted {
			return nil, errs.New(errs.APIInvalidRequest, "permission cannot be granted on a resource")
		}
		target = Scope{Type: ScopeResource, ID: g.ResourceID}
	} else if !validScope(g.Scope) {
		return nil, errs.New(errs.APIInvalidRequest, "invalid grant scope")
	}
	now := e.o.Clock.Now()
	if g.ExpiresAt != nil && !g.ExpiresAt.After(now) {
		return nil, errs.New(errs.APIInvalidRequest, "expiration must be in the future")
	}
	// 1. Management authority over the target (§9.1).
	mreq := Request{Permission: "principal.manage", Scope: g.Scope, CorrelationID: correlationID}
	if g.ResourceID != "" {
		mreq = Request{Permission: "resource.manage_permissions", ResourceID: g.ResourceID, CorrelationID: correlationID}
	}
	if _, err := e.Require(ctx, tx.Q, actor, mreq); err != nil {
		return nil, err
	}
	// 2. Possession of the delegated permission at the target (§9.2).
	hreq := Request{Permission: g.Permission, ResourceID: g.ResourceID, Scope: g.Scope, CorrelationID: correlationID}
	held := e.Authorize(ctx, tx.Q, actor, hreq)
	if !held.Allowed() {
		return nil, e.delegationDenied(actor, g.Permission, g.ResourceID, target, ReasonDelegationDenied, "caller does not hold the permission it is delegating")
	}
	system := held.Reason == ReasonSystem
	if perm.Protected && !system {
		return nil, e.delegationDenied(actor, g.Permission, g.ResourceID, target, ReasonDelegationDenied, "protected permissions cannot be delegated")
	}
	if !system {
		switch target.Type {
		case ScopeGlobal:
			return nil, e.delegationDenied(actor, g.Permission, g.ResourceID, target, ReasonDelegationDenied, "local grants cannot have global scope")
		case ScopeOrganization, ScopeTeam:
			// Organizational authority stays with the Dashboard (§9.5).
			return nil, e.delegationDenied(actor, g.Permission, g.ResourceID, target, ReasonPolicyBlocked, "organizational scopes are managed by organization policy")
		}
	}
	// 3. Recipient validity and self-delegation (§9.4).
	rp, err := tx.GetPrincipal(ctx, g.PrincipalID)
	if err != nil {
		return nil, err
	}
	if rp == nil || rp.Status != "active" {
		return nil, errs.New(errs.APIInvalidRequest, "recipient principal is not active")
	}
	switch rp.Type {
	case "local_user", "agent", "service", "group":
	default:
		return nil, errs.New(errs.APIInvalidRequest, "recipient principal type cannot hold grants")
	}
	self := rp.ID == actor.PrincipalID
	if actor.AgentInstanceID != "" {
		if a, err := tx.GetAgentInstance(ctx, actor.AgentInstanceID); err == nil && a != nil && a.UserPrincipalID == rp.ID {
			self = true
		}
	}
	if self {
		return nil, e.delegationDenied(actor, g.Permission, g.ResourceID, target, ReasonDelegationDenied, "a principal cannot delegate to itself")
	}
	// 4. Duration bounded by the authority chain (§9.2, §9.3).
	if !held.validUntil.IsZero() && (g.ExpiresAt == nil || g.ExpiresAt.After(held.validUntil)) {
		return nil, e.delegationDenied(actor, g.Permission, g.ResourceID, target, ReasonDelegationDenied, "delegated grant would outlive its authority")
	}
	ng := &storage.Grant{ID: ids.NewAt(now), PrincipalID: rp.ID, Permission: g.Permission, ScopeType: target.Type, GrantSource: "local"}
	if target.Type == ScopeResource {
		ng.ResourceID = &g.ResourceID
	} else if target.ID != "" {
		id := target.ID
		ng.ScopeID = &id
	}
	by := actor.PrincipalID
	ng.GrantedBy = &by
	if system {
		ng.GrantSource = "system"
	} else {
		gid := held.GrantID
		ng.AuthorityGrantID = &gid
	}
	if g.ExpiresAt != nil {
		x := clock.Format(*g.ExpiresAt)
		ng.ExpiresAt = &x
	}
	if err := tx.InsertGrant(ctx, ng); err != nil {
		return nil, err
	}
	ev := AuditEvent(held, EventGrantCreated)
	ev.Result, ev.ReasonCode = "success", nil
	ev.TargetType, ev.TargetID = ptr("grant"), ptr(ng.ID)
	ev.Details["recipient_principal_id"] = rp.ID
	ev.Details["scope_type"] = target.Type
	ev.Details["scope_id"] = target.ID
	if ng.AuthorityGrantID != nil {
		ev.Details["authority_grant_id"] = *ng.AuthorityGrantID
	}
	if err := tx.AppendAudit(ctx, ev); err != nil {
		return nil, err
	}
	return ng, nil
}

// Revoke revokes a grant and every grant derived from it (§9.3, §12.1). The
// actor needs the management permission for the grant's target. Revocation
// advances the authorization generation (trigger, migration 0002), so cached
// decisions die with the commit. Returns the IDs revoked.
func (e *Engine) Revoke(ctx context.Context, tx *storage.Tx, actor Subject, grantID, reason, correlationID string) ([]string, error) {
	g, err := tx.GetGrant(ctx, grantID)
	if err != nil {
		return nil, err
	}
	if g == nil || g.RevokedAt != nil {
		return nil, errs.New(errs.APIInvalidRequest, "grant not found or already revoked")
	}
	mreq := Request{Permission: "principal.manage", CorrelationID: correlationID}
	switch {
	case g.ResourceID != nil:
		mreq = Request{Permission: "resource.manage_permissions", ResourceID: *g.ResourceID, CorrelationID: correlationID}
	case g.ScopeID != nil:
		mreq.Scope = Scope{Type: g.ScopeType, ID: *g.ScopeID}
	default:
		mreq.Scope = Scope{Type: g.ScopeType}
	}
	if g.GrantSource == "organization" {
		// Organization grants are revoked only by verified policy (§9.5).
		return nil, e.delegationDenied(actor, g.Permission, "", Scope{Type: g.ScopeType}, ReasonPolicyBlocked, "organization grants are managed by organization policy")
	}
	d, err := e.Require(ctx, tx.Q, actor, mreq)
	if err != nil {
		return nil, err
	}
	if reason == "" {
		reason = "revoked"
	}
	if _, err := tx.RevokeGrant(ctx, g.ID, actor.PrincipalID, reason); err != nil {
		return nil, err
	}
	dep, err := tx.RevokeDependentGrants(ctx, g.ID, actor.PrincipalID)
	if err != nil {
		return nil, err
	}
	ev := AuditEvent(d, EventGrantRevoked)
	ev.TargetType, ev.TargetID = ptr("grant"), ptr(g.ID)
	ev.Details["revoked_permission"] = g.Permission
	ev.Details["holder_principal_id"] = g.PrincipalID
	ev.Details["dependent_grant_ids"] = dep
	if err := tx.AppendAudit(ctx, ev); err != nil {
		return nil, err
	}
	return append([]string{g.ID}, dep...), nil
}

// EnsureOwnerAuthority gives the owner a system-sourced global grant for every
// registered permission it has never held. A grant the owner once held and
// that was later revoked is not re-created. Global grants never reach
// organization scope (§6.3), so this cannot bypass organizational authority.
func EnsureOwnerAuthority(ctx context.Context, tx *storage.Tx, ownerID, systemID string) (int, error) {
	existing, err := tx.ListGrants(ctx, storage.GrantFilter{PrincipalIDs: []string{ownerID}, IncludeRevoked: true})
	if err != nil {
		return 0, err
	}
	have := map[string]bool{}
	for _, g := range existing {
		if g.ScopeType == ScopeGlobal && g.GrantSource == "system" {
			have[g.Permission] = true
		}
	}
	n := 0
	for _, name := range Names() {
		if have[name] {
			continue
		}
		sys := systemID
		if err := tx.InsertGrant(ctx, &storage.Grant{ID: ids.NewAt(tx.Now()), PrincipalID: ownerID, Permission: name,
			ScopeType: ScopeGlobal, GrantSource: "system", GrantedBy: &sys}); err != nil {
			return n, err
		}
		n++
	}
	if n > 0 {
		sys := systemID
		if err := tx.AppendAudit(ctx, &storage.AuditEvent{EventType: EventGrantCreated, ActorPrincipalID: &sys,
			TargetType: ptr("principal"), TargetID: ptr(ownerID), Result: "success",
			Details: map[string]any{"bootstrap_owner_grants": n}}); err != nil {
			return n, err
		}
	}
	return n, nil
}

func ptr(s string) *string { return &s }
