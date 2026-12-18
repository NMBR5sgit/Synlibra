package authorization

import (
	"context"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Require authorizes r and returns nil on allow or a client-safe wire error
// (R-08, R-09). Non-allow decisions are reported to Options.OnDecision.
func (e *Engine) Require(ctx context.Context, q storage.Q, s Subject, r Request) (Decision, error) {
	d := e.Authorize(ctx, q, s, r)
	if d.Allowed() {
		return d, nil
	}
	if e.o.OnDecision != nil {
		e.o.OnDecision(d)
	}
	return d, e.wireError(ctx, q, s, d)
}

// wireError maps a non-allow decision to a wire error. A caller that cannot
// read a targeted resource always gets CORE.RESOURCE.NOT_FOUND, so neither
// existence nor state is disclosed (AUTHZ §15.3, R-08).
func (e *Engine) wireError(ctx context.Context, q storage.Q, s Subject, d Decision) error {
	details := map[string]any{"reason_code": d.Reason}
	if d.targeted && d.Outcome != IdentityInvalid && d.Outcome != EvaluationError {
		readable := d.Outcome == ResourceUnavailable && d.GrantID != ""
		if !readable && d.Permission != "resource.read" && d.Reason != ReasonResourceNotFound {
			rd := e.Authorize(ctx, q, s, Request{Permission: "resource.read", ResourceID: d.ResourceID})
			readable = rd.Allowed()
		}
		if !readable {
			return errs.New(errs.ResourceNotFound, "resource not found").WithDetails(map[string]any{"reason_code": ReasonResourceNotFound})
		}
	}
	switch d.Outcome {
	case IdentityInvalid:
		switch d.Reason {
		case ReasonAgentRevoked:
			return errs.New(errs.APIAgentRevoked, "agent registration revoked").WithDetails(details)
		case ReasonAgentUnregistered:
			return errs.New(errs.APIAgentNotRegistered, "agent instance not registered").WithDetails(details)
		}
		return errs.New(errs.APIAuthenticationFailed, "caller identity is not valid").WithDetails(details)
	case ResourceUnavailable:
		if d.resourceState == "quarantined" {
			return errs.New(errs.ResourceQuarantined, "resource is quarantined").WithDetails(details)
		}
		return errs.New(errs.ResourceInvalidState, "operation not allowed in the resource's current state").WithDetails(details)
	case EvaluationError:
		return errs.New(errs.PermissionDenied, "authorization could not be evaluated").WithDetails(details).WithRetryable(d.Reason == ReasonStateUnavailable)
	case Conflict:
		return errs.New(errs.RuleConflict, "conflicting mandatory restrictions").WithDetails(details)
	}
	if d.Reason == ReasonScopeMismatch {
		return errs.New(errs.PermissionScopeDenied, "operation not authorized in this scope").WithDetails(details)
	}
	return errs.New(errs.PermissionDenied, "operation not authorized").WithDetails(details)
}

// AuditEvent builds the audit record for a decision (AUTHZ §14). Details hold
// identifiers and reason codes only, never protected content (§14.3).
func AuditEvent(d Decision, eventType string) *storage.AuditEvent {
	ev := &storage.AuditEvent{EventType: eventType, Details: map[string]any{
		"permission":               d.Permission,
		"decision":                 string(d.Outcome),
		"authorization_generation": d.AuthzGeneration,
		"policy_generation":        d.PolicyGeneration,
	}}
	opt := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	ev.CorrelationID = opt(d.CorrelationID)
	if d.Outcome == IdentityInvalid {
		// The claimed identifiers may not exist (spoofing attempts); they are
		// recorded as claims, never in the actor reference columns.
		for k, v := range map[string]string{"claimed_principal_id": d.PrincipalID, "claimed_machine_id": d.MachineID, "claimed_agent_instance_id": d.AgentInstanceID} {
			if v != "" {
				ev.Details[k] = v
			}
		}
	} else {
		ev.ActorPrincipalID, ev.MachineID, ev.AgentInstanceID = opt(d.PrincipalID), opt(d.MachineID), opt(d.AgentInstanceID)
	}
	if d.ResourceID != "" {
		ev.TargetType, ev.TargetID = opt("resource"), opt(d.ResourceID)
	} else if d.Scope.Type != "" {
		ev.TargetType, ev.TargetID = opt(d.Scope.Type), opt(d.Scope.ID)
	}
	if d.GrantID != "" {
		ev.Details["grant_id"] = d.GrantID
	}
	switch d.Outcome {
	case Allow:
		ev.Result = "success"
	case EvaluationError:
		ev.Result = "failed"
	default:
		ev.Result = "denied"
	}
	ev.ReasonCode = opt(d.Reason)
	return ev
}

// Purge drops the decision cache (tests, policy activation).
func (e *Engine) Purge() { e.cache.purge() }
