package authorization

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Outcome is an internal authorization outcome (AUTHZ §11.3).
type Outcome string

// Outcomes.
const (
	Allow                  Outcome = "allow"
	Deny                   Outcome = "deny"
	PolicyBlocked          Outcome = "policy_blocked"
	CapabilityInsufficient Outcome = "capability_insufficient"
	IdentityInvalid        Outcome = "identity_invalid"
	ResourceUnavailable    Outcome = "resource_unavailable"
	Conflict               Outcome = "conflict"
	EvaluationError        Outcome = "evaluation_error"
)

// Reason codes (AUTHZ §16). They travel in error.details.reason_code and
// audit_events.reason_code (R-09). Codes marked "extension" are additions
// documented in docs/SPEC_RECONCILIATION.md R-11.
const (
	ReasonIdentityRequired      = "AUTHN.IDENTITY_REQUIRED"
	ReasonIdentityInvalid       = "AUTHN.IDENTITY_INVALID"
	ReasonPrincipalRevoked      = "AUTHN.PRINCIPAL_REVOKED"
	ReasonAgentUnregistered     = "AUTHN.AGENT_UNREGISTERED"
	ReasonAgentRevoked          = "AUTHN.AGENT_REVOKED" // extension
	ReasonMachineRevoked        = "AUTHN.MACHINE_REVOKED"
	ReasonPermissionDenied      = "AUTHZ.PERMISSION_DENIED"
	ReasonPermissionUnknown     = "AUTHZ.PERMISSION_UNKNOWN" // extension
	ReasonScopeMismatch         = "AUTHZ.SCOPE_MISMATCH"
	ReasonGrantExpired          = "AUTHZ.GRANT_EXPIRED"
	ReasonDelegationDenied      = "AUTHZ.DELEGATION_DENIED"
	ReasonPolicyBlocked         = "AUTHZ.POLICY_BLOCKED"
	ReasonCapabilityInsufficent = "AUTHZ.CAPABILITY_INSUFFICIENT"
	ReasonResourceNotFound      = "AUTHZ.RESOURCE_NOT_FOUND"   // extension
	ReasonResourceUnavailable   = "AUTHZ.RESOURCE_UNAVAILABLE" // extension
	ReasonStateUnavailable      = "AUTHZ.STATE_UNAVAILABLE"
	ReasonConflict              = "AUTHZ.CONFLICT"
	ReasonEvaluationFailed      = "AUTHZ.EVALUATION_FAILED"
	ReasonSystem                = "AUTHZ.SYSTEM_PRINCIPAL" // extension: Core-internal operations
)

// Subject identifies the caller. It carries IDs only, all derived by Core
// from the transport and the registration record, never from request
// content. The engine re-reads every attribute from authoritative state.
type Subject struct {
	PrincipalID     string
	AgentInstanceID string
	MachineID       string
}

// Scope is a target scope.
type Scope struct {
	Type string `json:"scope_type"`
	ID   string `json:"scope_id"`
}

// Request is one authorization question.
type Request struct {
	Permission string
	// ResourceID is required for resource-targeted permissions and must be
	// empty otherwise.
	ResourceID string
	// Scope is the target scope for non-resource permissions.
	Scope Scope
	// RequiredCapability raises the agent capability needed (enforcement
	// operations, AUTHZ §8.2). 0 = the permission's default.
	RequiredCapability int
	// Check is an optional operation-specific requirement (§11.2 step 13).
	Check         func(ctx context.Context, q storage.Q, c *Context, res *storage.Resource) (Outcome, string)
	CorrelationID string
}

// Context is the authenticated, Core-constructed scope context (AUTHZ §6.2).
type Context struct {
	Principal *storage.Principal
	Agent     *storage.AgentInstance
	Machine   *storage.Machine
	// HumanID is the human the request is attributed to: the principal itself
	// for local users, the registering user for agents.
	HumanID string
	// LocalGroups are active local groups; Teams are organization groups and
	// are only populated in verified organizational mode (§6.4).
	LocalGroups []string
	Teams       []string
	// OrganizationID is set only when enrollment is verified (§3.5).
	OrganizationID string
	// CapabilityLevel is the agent's approved level (0 for non-agents).
	CapabilityLevel int
	// validUntil is the earliest expiry of the authorizing grant chain.
	validUntil  time.Time
	grantSource string
}

// Decision is the engine's answer.
type Decision struct {
	Outcome          Outcome `json:"decision"`
	Reason           string  `json:"reason_code"`
	Permission       string  `json:"permission"`
	ResourceID       string  `json:"resource_id,omitempty"`
	Scope            Scope   `json:"scope"`
	GrantID          string  `json:"grant_id,omitempty"`
	GrantSource      string  `json:"grant_source,omitempty"`
	AuthzGeneration  int64   `json:"authorization_generation"`
	PolicyGeneration int64   `json:"policy_generation"`
	Cached           bool    `json:"cached"`
	// Subject IDs as resolved (for audit).
	PrincipalID     string `json:"-"`
	AgentInstanceID string `json:"-"`
	MachineID       string `json:"-"`
	CorrelationID   string `json:"-"`
	// resourceState is internal (never shown to unauthorized callers).
	resourceState string
	targeted      bool
	validUntil    time.Time
}

// Allowed reports whether the outcome is allow.
func (d Decision) Allowed() bool { return d.Outcome == Allow }

// Restrictions evaluates verified mandatory organizational restrictions
// (AUTHZ §7.2). Implemented by the policy subsystem (Phase 10); nil in
// standalone mode. It returns "" when nothing applies, PolicyBlocked when a
// restriction prohibits the operation and Conflict for contradictory
// equal-authority conditions (§7.5).
type Restrictions interface {
	Evaluate(ctx context.Context, q storage.Q, c *Context, p *Permission, res *storage.Resource, target Scope) (Outcome, string, error)
}

// Options configure an Engine.
type Options struct {
	Clock             clock.Clock
	SystemPrincipalID string
	LocalMachineID    string
	Restrictions      Restrictions
	// OnDecision is called for every non-allow decision from Require (denial
	// audit, AUTHZ §14.1). It must not block on the writer connection.
	OnDecision func(Decision)
	CacheSize  int
}

// Engine is the authoritative authorization engine.
type Engine struct {
	o     Options
	cache *decisionCache
	stats Stats
}

// Stats counts engine work (observability / tests).
type Stats struct {
	mu                             sync.Mutex
	Evaluations, CacheHits, Misses int64
}

// Snapshot returns a copy of the counters.
func (e *Engine) Snapshot() (evals, hits int64) {
	e.stats.mu.Lock()
	defer e.stats.mu.Unlock()
	return e.stats.Evaluations, e.stats.CacheHits
}

// New creates an engine.
func New(o Options) *Engine {
	if o.Clock == nil {
		o.Clock = clock.System{}
	}
	if o.CacheSize <= 0 {
		o.CacheSize = 4096
	}
	return &Engine{o: o, cache: newCache(o.CacheSize)}
}

func deny(o Outcome, reason string) Decision { return Decision{Outcome: o, Reason: reason} }

// Authorize evaluates r for s against authoritative state read through q
// (pass tx.Q inside a mutation so the check and the change share one
// transaction). It never returns an error: failures become
// evaluation_error decisions (fail-safe, AUTHZ §11.4).
func (e *Engine) Authorize(ctx context.Context, q storage.Q, s Subject, r Request) Decision {
	d := e.authorize(ctx, q, s, r)
	d.Permission, d.PrincipalID, d.AgentInstanceID, d.MachineID, d.CorrelationID = r.Permission, s.PrincipalID, s.AgentInstanceID, s.MachineID, r.CorrelationID
	if d.ResourceID == "" {
		d.ResourceID = r.ResourceID
	}
	return d
}

func (e *Engine) authorize(ctx context.Context, q storage.Q, s Subject, r Request) Decision {
	authzGen, policyGen, err := q.Generations(ctx)
	if err != nil {
		return deny(EvaluationError, ReasonStateUnavailable)
	}
	stamp := func(d Decision) Decision { d.AuthzGeneration, d.PolicyGeneration = authzGen, policyGen; return d }
	perm := Lookup(r.Permission)
	key := cacheKey(s, r)
	// Without a live generation counter nothing could invalidate a cached
	// decision, so caching is disabled (fail safe, AUTHZ §13.5).
	cacheable := authzGen > 0 && perm != nil && !perm.Sensitive && !perm.Protected && r.Check == nil
	if cacheable {
		if d, ok := e.cache.get(key, authzGen, policyGen, e.o.Clock.Now()); ok {
			e.count(true)
			d.Cached = true
			return d
		}
	}
	e.count(false)
	d := stamp(e.evaluate(ctx, q, s, r, perm))
	if cacheable && d.Outcome != EvaluationError {
		e.cache.put(key, authzGen, policyGen, d)
	}
	return d
}

func (e *Engine) count(hit bool) {
	e.stats.mu.Lock()
	if hit {
		e.stats.CacheHits++
	} else {
		e.stats.Evaluations++
	}
	e.stats.mu.Unlock()
}

// evaluate implements the AUTHZ §11.2 sequence.
func (e *Engine) evaluate(ctx context.Context, q storage.Q, s Subject, r Request, perm *Permission) Decision {
	// 1. Authenticated connection.
	if s.PrincipalID == "" || s.MachineID == "" {
		return deny(IdentityInvalid, ReasonIdentityRequired)
	}
	c := &Context{}
	// 2. Principal active.
	pr, err := q.GetPrincipal(ctx, s.PrincipalID)
	if err != nil {
		return deny(EvaluationError, ReasonStateUnavailable)
	}
	if pr == nil {
		return deny(IdentityInvalid, ReasonIdentityInvalid)
	}
	if pr.Status != "active" {
		return deny(IdentityInvalid, ReasonPrincipalRevoked)
	}
	switch pr.Type {
	case "local_user", "service", "agent", "system":
	default: // groups and organizations never act directly
		return deny(IdentityInvalid, ReasonIdentityInvalid)
	}
	c.Principal, c.HumanID = pr, pr.ID
	// 3. Machine and agent instance active.
	if e.o.LocalMachineID != "" && s.MachineID != e.o.LocalMachineID {
		return deny(IdentityInvalid, ReasonMachineRevoked)
	}
	m, err := q.GetMachine(ctx, s.MachineID)
	if err != nil {
		return deny(EvaluationError, ReasonStateUnavailable)
	}
	if m == nil || (m.Status != "active" && m.Status != "pending_enrollment") {
		return deny(IdentityInvalid, ReasonMachineRevoked)
	}
	c.Machine = m
	if pr.Type == "agent" && s.AgentInstanceID == "" {
		return deny(IdentityInvalid, ReasonAgentUnregistered)
	}
	if s.AgentInstanceID != "" {
		a, err := q.GetAgentInstance(ctx, s.AgentInstanceID)
		if err != nil {
			return deny(EvaluationError, ReasonStateUnavailable)
		}
		switch {
		case a == nil || a.PrincipalID != pr.ID || a.MachineID != m.ID:
			return deny(IdentityInvalid, ReasonAgentUnregistered)
		case a.Status != "active":
			return deny(IdentityInvalid, ReasonAgentRevoked)
		}
		u, err := q.GetPrincipal(ctx, a.UserPrincipalID)
		if err != nil {
			return deny(EvaluationError, ReasonStateUnavailable)
		}
		if u == nil || u.Status != "active" {
			return deny(IdentityInvalid, ReasonPrincipalRevoked)
		}
		c.Agent, c.HumanID, c.CapabilityLevel = a, a.UserPrincipalID, a.CapabilityLevel
	}
	// 4. Permission name.
	if perm == nil {
		return deny(Deny, ReasonPermissionUnknown)
	}
	// 5. Target resource and its state.
	var res *storage.Resource
	var target Scope
	if perm.ResourceTargeted && r.ResourceID == "" {
		// Scope-level holding of a resource permission (delegation, list
		// filtering): evaluated against the scope with no resource.
		if !validScope(r.Scope) {
			return deny(EvaluationError, ReasonEvaluationFailed)
		}
		target = r.Scope
	} else if perm.ResourceTargeted {
		res, err = q.GetResource(ctx, r.ResourceID)
		if err != nil {
			return deny(EvaluationError, ReasonStateUnavailable)
		}
		if res == nil {
			d := deny(ResourceUnavailable, ReasonResourceNotFound)
			d.targeted = true
			return d
		}
		target = resourceScope(res, m.ID)
	} else {
		if r.ResourceID != "" || !validScope(r.Scope) {
			return deny(EvaluationError, ReasonEvaluationFailed)
		}
		target = r.Scope
	}
	// 6. Authenticated scope context.
	ps, err := q.GetPolicyState(ctx)
	if err != nil {
		return deny(EvaluationError, ReasonStateUnavailable)
	}
	if ps.OrganizationID != nil && m.OrganizationID != nil && *ps.OrganizationID == *m.OrganizationID && m.Status == "active" {
		c.OrganizationID = *ps.OrganizationID
	}
	groups, err := q.GroupsOf(ctx, pr.ID)
	if err != nil {
		return deny(EvaluationError, ReasonStateUnavailable)
	}
	for _, g := range groups {
		gp, err := q.GetPrincipal(ctx, g)
		if err != nil {
			return deny(EvaluationError, ReasonStateUnavailable)
		}
		switch {
		case gp == nil:
		case gp.Source == "organization":
			if c.OrganizationID != "" { // teams only from verified org policy (§6.4)
				c.Teams = append(c.Teams, g)
			}
		default:
			c.LocalGroups = append(c.LocalGroups, g)
		}
	}
	mk := func(o Outcome, reason string) Decision {
		d := deny(o, reason)
		d.Scope, d.targeted = target, perm.ResourceTargeted && r.ResourceID != ""
		if res != nil {
			d.resourceState = res.LifecycleState
		}
		return d
	}
	// The system principal performs Core-internal operations; it is still
	// subject to lifecycle-state checks below.
	if pr.Type == "system" {
		if e.o.SystemPrincipalID == "" || pr.ID != e.o.SystemPrincipalID {
			return mk(IdentityInvalid, ReasonIdentityInvalid)
		}
		if res != nil && !perm.stateAllowed(res.LifecycleState) {
			return mk(ResourceUnavailable, ReasonResourceUnavailable)
		}
		return mk(Allow, ReasonSystem)
	}
	// 7. Core security restrictions: organization-scope targets require
	// verified organizational mode.
	if target.Type == ScopeOrganization && c.OrganizationID == "" {
		return mk(Deny, ReasonStateUnavailable)
	}
	// 8. Mandatory organizational restrictions.
	if e.o.Restrictions != nil {
		o, reason, err := e.o.Restrictions.Evaluate(ctx, q, c, perm, res, target)
		if err != nil {
			return mk(EvaluationError, ReasonStateUnavailable)
		}
		switch o {
		case "":
		case PolicyBlocked, Conflict:
			if reason == "" {
				reason = map[Outcome]string{PolicyBlocked: ReasonPolicyBlocked, Conflict: ReasonConflict}[o]
			}
			return mk(o, reason)
		default:
			return mk(EvaluationError, ReasonEvaluationFailed)
		}
	}
	// 9. Agent capability (independent of permissions, §8.2).
	need := max(perm.MinCapability, r.RequiredCapability)
	if c.Agent != nil && c.CapabilityLevel < need {
		return mk(CapabilityInsufficient, ReasonCapabilityInsufficent)
	}
	if c.Agent == nil && r.RequiredCapability > 1 {
		// Enforcement behaviour is a host-integration property; a direct
		// (non-agent) caller cannot provide it.
		return mk(CapabilityInsufficient, ReasonCapabilityInsufficent)
	}
	// 10-11. Valid grants.
	gid, reason, err := e.findGrant(ctx, q, c, perm, res, target)
	if err != nil {
		return mk(EvaluationError, ReasonStateUnavailable)
	}
	if gid == "" {
		if reason == ReasonPolicyBlocked {
			return mk(PolicyBlocked, reason)
		}
		return mk(Deny, reason)
	}
	// 12. Lifecycle / integrity state (after grants so that unauthorized
	// callers learn nothing about the resource's state).
	if res != nil && !perm.stateAllowed(res.LifecycleState) {
		d := mk(ResourceUnavailable, ReasonResourceUnavailable)
		d.GrantID = gid
		return d
	}
	// 13. Operation-specific requirements.
	if r.Check != nil {
		if o, why := r.Check(ctx, q, c, res); o != "" && o != Allow {
			d := mk(o, why)
			d.GrantID = gid
			return d
		}
	}
	// 14. Allow.
	d := mk(Allow, "")
	d.GrantID, d.GrantSource, d.validUntil = gid, c.grantSource, c.validUntil
	return d
}

// resourceScope maps a resource to its target scope.
func resourceScope(res *storage.Resource, machineID string) Scope {
	switch res.Scope {
	case "personal":
		return Scope{Type: ScopeUser, ID: res.OwnerPrincipalID}
	case "organization":
		if res.OrganizationID != nil {
			return Scope{Type: ScopeOrganization, ID: *res.OrganizationID}
		}
	}
	return Scope{Type: ScopeMachine, ID: machineID}
}

func validScope(s Scope) bool {
	switch s.Type {
	case ScopeGlobal:
		return s.ID == ""
	case ScopeUser, ScopeAgent, ScopeMachine, ScopeTeam, ScopeOrganization:
		return s.ID != "" && len(s.ID) <= 128
	}
	return false
}

// contextMatches reports whether the authenticated context belongs to the
// scope (AUTHZ §6.3).
func contextMatches(c *Context, s Scope) bool {
	switch s.Type {
	case ScopeUser:
		return c.HumanID == s.ID
	case ScopeAgent:
		return c.Agent != nil && (c.Agent.PrincipalID == s.ID || c.Agent.ID == s.ID)
	case ScopeMachine:
		return c.Machine.ID == s.ID
	case ScopeTeam:
		for _, t := range c.Teams {
			if t == s.ID {
				return true
			}
		}
	case ScopeOrganization:
		return c.OrganizationID != "" && c.OrganizationID == s.ID
	}
	return false
}

// findGrant returns the first valid grant (by ID) that authorizes perm on
// target, or "" and the most specific reason it failed.
func (e *Engine) findGrant(ctx context.Context, q storage.Q, c *Context, perm *Permission, res *storage.Resource, target Scope) (string, string, error) {
	holders := append([]string{c.Principal.ID}, c.LocalGroups...)
	holders = append(holders, c.Teams...)
	grants, err := q.ListGrants(ctx, storage.GrantFilter{PrincipalIDs: holders, Permission: perm.Name})
	if err != nil {
		return "", "", err
	}
	now := e.o.Clock.Now()
	reason := ReasonPermissionDenied
	worse := func(r string) {
		rank := map[string]int{ReasonPermissionDenied: 0, ReasonScopeMismatch: 1, ReasonGrantExpired: 2, ReasonPolicyBlocked: 3}
		if rank[r] > rank[reason] {
			reason = r
		}
	}
	for _, g := range grants {
		if expired(g, now) {
			worse(ReasonGrantExpired)
			continue
		}
		if !e.scopeApplies(c, g, res, target) {
			worse(ReasonScopeMismatch)
			continue
		}
		switch g.GrantSource {
		case "organization":
			if c.OrganizationID == "" { // org grants need verified enrollment
				worse(ReasonScopeMismatch)
				continue
			}
		case "local":
			if perm.OrgControlled && target.Type == ScopeOrganization {
				// Organization-owned resources: local grants cannot change them (§7.3).
				worse(ReasonPolicyBlocked)
				continue
			}
		}
		exp := earliest(time.Time{}, g)
		ok, err := e.chainValid(ctx, q, g, now, &exp)
		if err != nil {
			return "", "", err
		}
		if !ok {
			worse(ReasonDelegationDenied)
			continue
		}
		c.validUntil, c.grantSource = exp, g.GrantSource
		return g.ID, "", nil
	}
	if reason == ReasonDelegationDenied {
		reason = ReasonPermissionDenied
	}
	return "", reason, nil
}

// expired reports whether g has expired at now. An unparseable expiry is
// treated as expired (fail safe).
func expired(g *storage.Grant, now time.Time) bool {
	if g.ExpiresAt == nil {
		return false
	}
	t, err := clock.Parse(*g.ExpiresAt)
	return err != nil || !now.Before(t)
}

// earliestExpiry returns the earliest expiry along the grant chain (zero if none).
func earliest(a time.Time, g *storage.Grant) time.Time {
	if g.ExpiresAt == nil {
		return a
	}
	t, err := clock.Parse(*g.ExpiresAt)
	if err != nil {
		return a
	}
	if a.IsZero() || t.Before(a) {
		return t
	}
	return a
}

// scopeApplies implements the AUTHZ §6.3 table for one grant.
func (e *Engine) scopeApplies(c *Context, g *storage.Grant, res *storage.Resource, target Scope) bool {
	switch g.ScopeType {
	case ScopeResource:
		return res != nil && g.ResourceID != nil && *g.ResourceID == res.ID
	case ScopeGlobal:
		// Only system- or organization-issued global grants are valid, and a
		// global grant never crosses into organization scope (§6.3).
		if g.GrantSource == "local" {
			return false
		}
		return target.Type != ScopeOrganization || g.GrantSource == "organization"
	}
	if g.ScopeID == nil {
		return false
	}
	gs := Scope{Type: g.ScopeType, ID: *g.ScopeID}
	if gs != target || !contextMatches(c, gs) {
		return false
	}
	return true
}

// chainValid verifies a delegated grant's authority chain: every ancestor
// live and unexpired, every granting principal active (§9.3).
func (e *Engine) chainValid(ctx context.Context, q storage.Q, g *storage.Grant, now time.Time, exp *time.Time) (bool, error) {
	cur := g
	for depth := 0; depth < 16; depth++ {
		if cur.GrantSource == "local" && cur.GrantedBy != nil && *cur.GrantedBy != e.o.SystemPrincipalID {
			p, err := q.GetPrincipal(ctx, *cur.GrantedBy)
			if err != nil {
				return false, err
			}
			if p == nil || p.Status != "active" {
				return false, nil
			}
		}
		if cur.AuthorityGrantID == nil {
			return true, nil
		}
		parent, err := q.GetGrant(ctx, *cur.AuthorityGrantID)
		if err != nil {
			return false, err
		}
		if parent == nil || parent.RevokedAt != nil || expired(parent, now) {
			return false, nil
		}
		*exp = earliest(*exp, parent)
		cur = parent
	}
	return false, nil // too deep: fail safe
}

// cacheKey identifies a decision (AUTHZ §13.2; generations are checked on lookup).
func cacheKey(s Subject, r Request) string {
	return strings.Join([]string{s.PrincipalID, s.AgentInstanceID, s.MachineID, r.Permission, r.ResourceID,
		r.Scope.Type, r.Scope.ID, string(rune('0' + r.RequiredCapability))}, "\x00")
}
