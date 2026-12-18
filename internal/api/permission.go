package api

import (
	"context"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
)

// FeaturePermission is advertised when permission.check is registered.
const FeaturePermission = "permission.check"

type permissionCheckParams struct {
	PrincipalID *string              `json:"principal_id"`
	ResourceID  *string              `json:"resource_id"`
	Permission  string               `json:"permission"`
	Scope       *authorization.Scope `json:"scope"`
}

// PermissionCheckResult is the permission.check data object (API §10.1).
type PermissionCheckResult struct {
	Allowed                 bool    `json:"allowed"`
	DecisionSource          *string `json:"decision_source"`
	ReasonCode              *string `json:"reason_code"`
	AuthorizationGeneration int64   `json:"authorization_generation"`
}

func (s *Server) registerPermission() {
	s.Register(&Method{Name: "permission.check", Feature: FeaturePermission, SelfAuthorized: true, Timeout: TimeoutHealth, Fn: s.permissionCheck})
}

// decisionSource maps a decision to the API's decision_source vocabulary.
func decisionSource(d authorization.Decision) *string {
	var v string
	switch {
	case d.Outcome == authorization.PolicyBlocked:
		v = "explicit_deny"
	case !d.Allowed():
		return nil
	case d.GrantSource == "organization":
		v = "organization_policy"
	case d.GrantSource == "local":
		v = "local_permission"
	default:
		v = "system_baseline"
	}
	return &v
}

// permissionCheck is informational (API §10.1): it never authorizes the
// operation it describes. Checking another principal requires principal.view
// on that principal. Results never disclose whether an unreadable resource
// exists: such checks report AUTHZ.PERMISSION_DENIED.
func (s *Server) permissionCheck(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p permissionCheckParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	bad := func(field string) error {
		return errs.New(errs.APIInvalidRequest, "invalid permission.check parameters").WithDetails(map[string]any{"field": field})
	}
	perm := authorization.Lookup(p.Permission)
	if perm == nil {
		return nil, bad("permission")
	}
	if p.ResourceID != nil && !ids.IsUUID(*p.ResourceID) {
		return nil, bad("resource_id")
	}
	if p.ResourceID != nil && p.Scope != nil {
		return nil, bad("scope")
	}
	if p.ResourceID != nil && !perm.ResourceTargeted {
		return nil, bad("resource_id")
	}
	if p.ResourceID == nil && p.Scope == nil {
		return nil, bad("scope")
	}
	if p.PrincipalID != nil && !ids.IsUUID(*p.PrincipalID) {
		return nil, bad("principal_id")
	}
	q := s.deps.DB.Read()
	caller := sess.Subject(s.deps.MachineID)
	target := caller
	if p.PrincipalID != nil && *p.PrincipalID != caller.PrincipalID {
		if _, err := s.deps.Authz.Require(ctx, q, caller, authorization.Request{Permission: "principal.view",
			Scope: authorization.Scope{Type: authorization.ScopeUser, ID: *p.PrincipalID}, CorrelationID: req.RequestID}); err != nil {
			return nil, err
		}
		target = authorization.Subject{PrincipalID: *p.PrincipalID, MachineID: s.deps.MachineID}
	}
	r := authorization.Request{Permission: p.Permission, CorrelationID: req.RequestID}
	if p.ResourceID != nil {
		r.ResourceID = *p.ResourceID
	} else {
		r.Scope = *p.Scope
	}
	d := s.deps.Authz.Authorize(ctx, q, target, r)
	reason := d.Reason
	if !d.Allowed() && r.ResourceID != "" {
		// Do not disclose existence or state of resources the caller cannot read.
		if rd := s.deps.Authz.Authorize(ctx, q, caller, authorization.Request{Permission: "resource.read", ResourceID: r.ResourceID}); !rd.Allowed() {
			reason = authorization.ReasonPermissionDenied
		}
	}
	out := PermissionCheckResult{Allowed: d.Allowed(), DecisionSource: decisionSource(d), AuthorizationGeneration: d.AuthzGeneration}
	if !d.Allowed() {
		out.ReasonCode = &reason
	}
	return out, nil
}
