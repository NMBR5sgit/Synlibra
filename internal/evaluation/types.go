// Package evaluation implements the Core matching and rule-evaluation
// pipeline (MATCH §14): Tier 1 mandatory selection, Tier 2 conditional
// selection, dependency resolution, authority and declared conflicts,
// acknowledgment requirements and delivery completeness. Authorization
// decisions come from the authorization engine (through the resource
// service), never from this package (MATCH §20).
package evaluation

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/rules"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Limits bound an evaluation (MATCH §18). Every limit produces an explicit
// result when exceeded, never a partial success.
type Limits struct {
	MaxCandidates      int
	MaxMandatory       int
	MaxResults         int // upper bound for Request.MaxResults
	DefaultResults     int
	MaxDependencyNodes int
	MaxDependencyDepth int
	MaxQueryLength     int
	MaxContextBytes    int
	Timeout            time.Duration
}

// DefaultLimits are the implementation-defined bounds (R-17).
var DefaultLimits = Limits{
	MaxCandidates: 10000,
	MaxMandatory:  1000,
	MaxResults:    1000,
	// No default cap (R-27, Standing Rules Database parity): Tier 2 is chosen by
	// each rule's own match conditions, so every match is returned. The default
	// is bounded only by MaxCandidates; a caller may still ask for a smaller
	// max_results (at most MaxResults).
	DefaultResults:     10000,
	MaxDependencyNodes: 1000,
	MaxDependencyDepth: 32,
	MaxQueryLength:     4096,
	MaxContextBytes:    65536,
	Timeout:            10 * time.Second,
}

// Budget measurement (MATCH §13.2): the byte length of each resource's
// canonical (JCS) document, the exact bytes Core delivers.
const (
	BudgetUnit   = "bytes"
	BudgetMethod = "jcs_document_bytes"
)

// Request is one evaluation request.
type Request struct {
	// Context is the caller-supplied matching context (MATCH §4.2), decoded
	// by the strict JSON decoder. Verified fields are added by Core.
	Context map[string]any
	// Query is optional free text whose terms are matched against Tier 2
	// triggers (R-05). It is never a matching field and never selects Tier 1.
	Query string
	// ResourceTypes restricts Tier 2 selection to these types. It never
	// filters Tier 1: mandatory rules cannot be filtered away.
	ResourceTypes []string
	// MaxResults bounds selected Tier 2 resources (0 = default).
	MaxResults int
	// MaxContentBytes is the declared delivery budget (0 = none declared).
	MaxContentBytes int64
	// IncludeDependencies delivers dependencies of Tier 2 resources too.
	// Required dependencies of Tier 1 rules are always part of the
	// mandatory set (MATCH §8.2).
	IncludeDependencies bool
	// IncludeContent returns each delivered resource's canonical document.
	IncludeContent bool
}

// Authority classifications in precedence order (MATCH §10.1).
const (
	AuthorityCore         = "core_security"
	AuthorityOrganization = "organization_policy"
	AuthorityLocalUser    = "local_user"
	AuthorityImported     = "imported"
	AuthorityUntrusted    = "untrusted"
)

// authorityRank: lower is higher authority.
var authorityRank = map[string]int{AuthorityCore: 1, AuthorityOrganization: 2, AuthorityLocalUser: 3, AuthorityImported: 4, AuthorityUntrusted: 5}

// AuthorityOf derives a resource's authority from its trust level, which only
// Core and verified processes set; content can never raise it (R-10, R-17).
func AuthorityOf(trust string) string {
	switch trust {
	case "system_trusted":
		return AuthorityCore
	case "organization_trusted":
		return AuthorityOrganization
	case "locally_trusted":
		return AuthorityLocalUser
	case "verified":
		return AuthorityImported
	}
	return AuthorityUntrusted
}

// Presentation tells an integration how to use delivered content.
const (
	PresentInstruction = "instruction"
	PresentInformation = "information"
)

// Selection reasons.
const (
	ReasonUnconditional   = "unconditional"
	ReasonMatched         = "matched"
	ReasonUnknownApplied  = "unknown_context_applied"
	ReasonExplicitRequest = "explicit_request"
	ReasonTrigger         = "trigger"
	ReasonDependency      = "dependency"
	ReasonOrgMandate      = "organization_mandate"
)

// Delivery statuses of a reference (MATCH §15.2, §15.4). Core never claims
// more than it did: "content_included" means the verified canonical document
// is in this result; transfer, receipt and host handling are later, separate
// states reported by the integration.
const (
	DeliveryIncluded    = "content_included"
	DeliveryReference   = "reference_only"
	DeliveryUndelivered = "not_delivered"
)

// Ref is a selected resource reference (MATCH §15.2).
type Ref struct {
	ResourceID     string          `json:"resource_id"`
	RevisionID     string          `json:"revision_id"`
	Type           string          `json:"resource_type"`
	Name           string          `json:"name"`
	Tier           int             `json:"tier"`
	Authority      string          `json:"authority"`
	TrustLevel     string          `json:"trust_level"`
	Scope          string          `json:"scope"`
	LifecycleState string          `json:"lifecycle_state"`
	Priority       int             `json:"priority"`
	Presentation   string          `json:"presentation"`
	Reason         string          `json:"selection_reason"`
	MatchedFields  []string        `json:"matched_fields"`
	ContentSHA256  string          `json:"content_sha256"`
	ContentSize    int64           `json:"content_size"`
	Dependencies   []string        `json:"required_dependencies"`
	ConflictIDs    []string        `json:"conflict_ids"`
	DeliveryStatus string          `json:"delivery_status"`
	Content        json.RawMessage `json:"content,omitempty"`
}

// Omission reasons (MATCH §9.4, §13.4, §17.7).
const (
	OmitExcluded          = "excluded"
	OmitUnknownContext    = "unknown_context"
	OmitBudget            = "optional_budget_exceeded"
	OmitResultLimit       = "result_limit"
	OmitDependency        = "dependency_unavailable"
	OmitOptionalDep       = "optional_dependency_unavailable"
	OmitUnavailable       = "unavailable"
	OmitCorrupt           = "integrity_failure"
	OmitInvalidDefinition = "invalid_definition"
	OmitExpired           = "outside_validity_period"
	OmitSuperseded        = "superseded"
	OmitOverridden        = "overridden_by_higher_authority"
	OmitRestricted        = "restricted_by_organization"
	// OmitOrgExpired: the organization's policy freshness expired and the
	// signed behavior is disable_organization_rules (R-27).
	OmitOrgExpired        = "organization_policy_expired"
	OmitUntrustedConflict = "unresolved_untrusted_conflict"
)

// Omission is a resource that was not delivered, with the reason. Only
// resources the caller may read are named (MATCH §7.3).
type Omission struct {
	ResourceID    string   `json:"resource_id"`
	Tier          int      `json:"tier"`
	Reason        string   `json:"reason"`
	UnknownFields []string `json:"unknown_fields,omitempty"`
	Related       []string `json:"related_resource_ids,omitempty"`
}

// Conflict is a declared conflict among selected resources (MATCH §10.6).
type Conflict struct {
	ConflictID   string            `json:"conflict_id"`
	Type         string            `json:"conflict_type"` // conflict_group | conflicts_with
	Group        string            `json:"conflict_group,omitempty"`
	Resources    []ConflictMember  `json:"resources"`
	Authority    string            `json:"authority"` // of the prevailing level
	Resolution   string            `json:"resolution_status"`
	Prevailing   []string          `json:"prevailing_resource_ids"`
	NextAction   string            `json:"required_next_action"`
	ScopeSummary map[string]string `json:"scopes"`
}

// ConflictMember identifies one resource in a conflict.
type ConflictMember struct {
	ResourceID string `json:"resource_id"`
	RevisionID string `json:"revision_id"`
	Authority  string `json:"authority"`
	Tier       int    `json:"tier"`
}

// Conflict resolutions.
const (
	ResolvedByAuthority = "resolved_by_authority"
	Unresolved          = "unresolved"
	UntrustedDropped    = "untrusted_content_withheld"
)

// DependencyRef is a resolved dependency delivered with the result. It keeps
// its own authority and trust; nothing is inherited (MATCH §11.3).
type DependencyRef struct {
	Ref
	RequiredBy []string `json:"required_by"`
	Required   bool     `json:"required"`
}

// Delivery reports budget and enforcement facts (MATCH §13, §12.5).
type Delivery struct {
	Unit                  string `json:"unit"`
	Method                string `json:"measurement_method"`
	Budget                *int64 `json:"budget"`
	MandatoryBytes        int64  `json:"mandatory_bytes"`
	OptionalBytes         int64  `json:"optional_bytes"`
	ContentIncluded       bool   `json:"content_included"`
	EnforcementCapability string `json:"enforcement_capability"`
	CanBlock              bool   `json:"can_block_managed_operations"`
	// EnforcementVerified is always false: Core cannot observe that a host
	// obeyed or enforced anything (MATCH §15.4).
	EnforcementVerified bool `json:"enforcement_verified"`
}

// Enforcement capabilities by verified agent capability level (API §5.3).
const (
	CapAdvisory  = "advisory_retrieval"
	CapLifecycle = "lifecycle_enforcement"
	CapExecution = "execution_enforcement"
)

// Error is a structured evaluation error (MATCH §15.1).
type Error struct {
	Code       string   `json:"code"`
	ResourceID string   `json:"resource_id,omitempty"`
	Fields     []string `json:"fields,omitempty"`
	Message    string   `json:"message"`
}

// Evaluation error codes.
const (
	ErrMandatoryUnavailable = "mandatory_resource_unavailable"
	ErrMandatoryCorrupt     = "mandatory_resource_corrupt"
	ErrMandatoryDependency  = "mandatory_dependency_unavailable"
	ErrMandatoryInvalid     = "mandatory_definition_invalid"
	ErrMandatoryUnknown     = "mandatory_context_unknown"
	ErrClarification        = "clarification_required"
	ErrUnknownFailure       = "unknown_context_failure"
	ErrMandatoryOverflow    = "mandatory_context_overflow"
	ErrInvalidSupersession  = "invalid_supersession"
	ErrDependencyCycle      = "dependency_cycle"
	ErrDependencyLimit      = "dependency_limit_exceeded"
	ErrCandidateLimit       = "candidate_limit_exceeded"
	ErrAcknowledgment       = "acknowledgment_required"
	ErrPolicyUnavailable    = "policy_unavailable"
	ErrPolicyStale          = "policy_stale"
	// ErrLockdown: the organization engaged its kill switch; nothing but the
	// lockdown rule (this error's message) is delivered.
	ErrLockdown = "organization_lockdown"
	// ErrOrgOverride reports that a caller or local setting tried to remove
	// organization content and was overridden (R-22). Informational.
	ErrOrgOverride           = "overridden_by_organization"
	ErrEnforcementLimitation = "enforcement_not_guaranteed"
	ErrAuditUnavailable      = "audit_unavailable"
	ErrUnresolvedConflict    = "unresolved_conflict"
)

// Result is the evaluation result contract (MATCH §15.1).
type Result struct {
	EvaluationID         string             `json:"evaluation_id"`
	ResultVersion        string             `json:"result_version"`
	Status               string             `json:"status"`
	PrincipalID          string             `json:"principal_id"`
	AgentInstanceID      *string            `json:"agent_instance_id"`
	MachineID            string             `json:"machine_id"`
	PolicyGeneration     int64              `json:"policy_generation"`
	ChangeSequence       int64              `json:"change_sequence"`
	MatchLanguage        string             `json:"matching_language_version"`
	EvaluatedAt          string             `json:"evaluated_at"`
	MandatoryComplete    bool               `json:"mandatory_complete"`
	MandatoryEvaluated   int                `json:"mandatory_evaluated_count"`
	MandatoryResources   []Ref              `json:"mandatory_resources"`
	ConditionalResources []Ref              `json:"conditional_resources"`
	Omissions            []Omission         `json:"omissions"`
	Conflicts            []Conflict         `json:"conflicts"`
	BlockingRequirements []RequirementState `json:"blocking_requirements"`
	Requirements         []RequirementState `json:"requirements"`
	Dependencies         []DependencyRef    `json:"dependencies"`
	Delivery             Delivery           `json:"delivery"`
	Errors               []Error            `json:"errors"`
	Context              []rules.KnownField `json:"context_fields"`
}

// AckBlocked reports whether every blocking cause is an acknowledgment
// requirement (for the require_acknowledgment decision).
func (r *Result) AckBlocked() bool {
	if r.Status != rules.StatusBlocked || len(r.BlockingRequirements) == 0 {
		return false
	}
	for _, e := range r.Errors {
		if e.Code != ErrAcknowledgment && e.Code != ErrEnforcementLimitation {
			return false
		}
	}
	return true
}

// OrgPolicy is the enforceable resource part of the active organizational
// policy for one person (R-22). Organization rules override anything a user
// set locally, and organization content always prevails over local content.
type OrgPolicy struct {
	Mandates     []Mandate
	Restrictions []Restriction
	// PayloadHashes maps a resource ID to the content digest the
	// organization declared for it; delivered content must match.
	PayloadHashes map[string]string
}

// Mandate is one organization-mandated resource.
type Mandate struct {
	ResourceID string
	RevisionID *string
}

// Restriction withholds matching non-organizational resources.
type Restriction struct {
	ID            string
	ResourceIDs   []string
	ResourceTypes []string
	// Authorities restricted; empty means every authority below organization.
	Authorities []string
}

// OrgPolicySource is implemented by requirement sources backed by signed
// organizational policy.
type OrgPolicySource interface {
	OrgPolicy(ctx context.Context, q storage.Q, human string) (*OrgPolicy, error)
}

// orgAuthority reports whether an authority is organization policy or higher;
// such content can never be excluded, restricted or outranked locally.
func orgAuthority(a string) bool {
	return authorityRank[a] != 0 && authorityRank[a] <= authorityRank[AuthorityOrganization]
}

// restricts reports whether r withholds candidate k.
func (r Restriction) restricts(k *cand) bool {
	if orgAuthority(k.authority) {
		return false
	}
	if len(r.Authorities) > 0 && !slices.Contains(r.Authorities, k.authority) {
		return false
	}
	return slices.Contains(r.ResourceIDs, k.res.ID) || slices.Contains(r.ResourceTypes, k.res.Type)
}
