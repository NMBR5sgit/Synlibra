package resources

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"unicode/utf8"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/rules"
	"github.com/NMBR5sgit/Synlibra/internal/semver"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Audit event types.
const (
	EventCreated         = "resource.created"
	EventRevised         = "resource.revised"
	EventStateChanged    = "resource.state_changed"
	EventInvalidRejected = "resource.state_change_rejected"
	EventTrustChanged    = "resource.trust_changed"
)

// Graph bounds (MATCH §18: dependency graph size and traversal depth).
const maxGraphNodes = 1000

// Service implements resource lifecycle operations.
type Service struct {
	authz    *authorization.Engine
	features func() []string
	aead     cipher.AEAD // seals resource.list continuation tokens
	quota    QuotaSource // optional organization storage cap (R-28)
}

// NewService returns a service. features lists the Core feature identifiers
// a document's compatibility.required_features may name.
func NewService(authz *authorization.Engine, features func() []string) *Service {
	if features == nil {
		features = func() []string { return nil }
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	return &Service{authz: authz, features: features, aead: aead}
}

func (s *Service) validator() *Validator { return NewValidator(s.features()) }

// Caller is the authenticated subject of an operation.
type Caller struct {
	Subject       authorization.Subject
	CorrelationID string
}

func (c Caller) actor() *string { return &c.Subject.PrincipalID }

func (c Caller) optAgent() *string {
	if c.Subject.AgentInstanceID == "" {
		return nil
	}
	return &c.Subject.AgentInstanceID
}

func (c Caller) optCorrelation() *string {
	if c.CorrelationID == "" {
		return nil
	}
	return &c.CorrelationID
}

func (s *Service) require(ctx context.Context, q storage.Q, c Caller, r authorization.Request) error {
	r.CorrelationID = c.CorrelationID
	_, err := s.authz.Require(ctx, q, c.Subject, r)
	return err
}

func (s *Service) readable(ctx context.Context, q storage.Q, c Caller, id string) authorization.Decision {
	return s.authz.Authorize(ctx, q, c.Subject, authorization.Request{Permission: "resource.read", ResourceID: id, CorrelationID: c.CorrelationID})
}

// human returns the human a request is attributed to (the registering user
// for agents). Called only after authorization has validated the subject.
func human(ctx context.Context, q storage.Q, sub authorization.Subject) (string, error) {
	if sub.AgentInstanceID == "" {
		return sub.PrincipalID, nil
	}
	a, err := q.GetAgentInstance(ctx, sub.AgentInstanceID)
	if err != nil {
		return "", err
	}
	if a == nil {
		return "", errs.New(errs.APIAgentNotRegistered, "")
	}
	return a.UserPrincipalID, nil
}

// MutationResult is returned by create, update and set_state.
type MutationResult struct {
	ResourceID       string    `json:"resource_id"`
	RevisionID       string    `json:"revision_id"`
	RevisionSequence int64     `json:"revision_sequence"`
	LifecycleState   string    `json:"lifecycle_state"`
	TrustLevel       string    `json:"trust_level"`
	EffectiveTier    int       `json:"effective_tier"`
	ChangeSequence   int64     `json:"change_sequence"`
	Warnings         []Warning `json:"warnings"`
}

// CreateInput are resource.create parameters after envelope decoding.
type CreateInput struct {
	Document      any
	ExpectedScope string
	ChangeReason  string
	Retrieval     any
	InitialState  string
}

func reasonText(s, field string) error {
	if s == "" || utf8.RuneCountInString(s) > 1024 {
		return errs.New(errs.APIInvalidRequest, "invalid parameters").WithDetails(map[string]any{"field": field})
	}
	if err := checkText(s, field, textOpt{min: 1, max: 1024}); err != nil {
		return errs.New(errs.APIInvalidRequest, "invalid parameters").WithDetails(map[string]any{"field": field})
	}
	return nil
}

func invalidParam(field string) error {
	return errs.New(errs.APIInvalidRequest, "invalid parameters").WithDetails(map[string]any{"field": field})
}

// Create creates a resource and its first revision atomically (API §9.1).
func (s *Service) Create(ctx context.Context, tx *storage.Tx, c Caller, in CreateInput) (*MutationResult, error) {
	if err := reasonText(in.ChangeReason, "change_reason"); err != nil {
		return nil, err
	}
	if in.InitialState == "" {
		in.InitialState = "draft"
	}
	if in.InitialState != "draft" && in.InitialState != "active" {
		return nil, invalidParam("initial_state")
	}
	var target authorization.Scope
	var orgID *string
	switch in.ExpectedScope {
	case "personal":
		h, err := human(ctx, tx.Q, c.Subject)
		if err != nil {
			return nil, err
		}
		target = authorization.Scope{Type: authorization.ScopeUser, ID: h}
	case "local_shared":
		target = authorization.Scope{Type: authorization.ScopeMachine, ID: c.Subject.MachineID}
	case "organization":
		ps, err := tx.GetPolicyState(ctx)
		if err != nil {
			return nil, err
		}
		// Without verified enrollment the engine denies organization scope;
		// the placeholder ID never matches a real organization.
		target = authorization.Scope{Type: authorization.ScopeOrganization, ID: "unenrolled"}
		if ps.OrganizationID != nil {
			target.ID, orgID = *ps.OrganizationID, ps.OrganizationID
		}
	default:
		return nil, invalidParam("expected_scope")
	}
	if err := s.require(ctx, tx.Q, c, authorization.Request{Permission: "resource.create", Scope: target}); err != nil {
		return nil, err
	}
	owner, err := human(ctx, tx.Q, c.Subject)
	if err != nil {
		return nil, err
	}
	d, err := s.validator().Parse(in.Document)
	if err != nil {
		return nil, err
	}
	// Agent-authored content is untrusted until a person changes it
	// directly; only direct local principals author locally trusted content.
	trust := "locally_trusted"
	if c.Subject.AgentInstanceID != "" {
		trust = "untrusted"
	}
	prof, warns, err := BuildProfile(d, in.Retrieval, trust)
	if err != nil {
		return nil, err
	}
	rid := ids.NewAt(tx.Now())
	res := &storage.Resource{ID: rid, Type: d.Type, OwnerPrincipalID: owner, Scope: in.ExpectedScope, OrganizationID: orgID,
		LifecycleState: "draft", TrustLevel: trust, CreatedBy: c.Subject.PrincipalID, UpdatedBy: c.Subject.PrincipalID}
	if err := tx.InsertResource(ctx, res); err != nil {
		return nil, err
	}
	rev, err := s.writeRevision(ctx, tx, c, res, nil, 1, d, prof, warns, in.ChangeReason)
	if err != nil {
		return nil, err
	}
	if err := tx.SetCurrentRevision(ctx, rid, rev.ID, nil, c.Subject.PrincipalID); err != nil {
		return nil, err
	}
	res.CurrentRevisionID = &rev.ID
	if in.InitialState == "active" {
		if err := s.require(ctx, tx.Q, c, authorization.Request{Permission: "resource.activate", ResourceID: rid}); err != nil {
			return nil, err
		}
		if err := s.checkActivation(ctx, tx.Q, c, d); err != nil {
			return nil, err
		}
		if err := tx.SetLifecycleState(ctx, rid, "active", &rev.ID, c.Subject.PrincipalID); err != nil {
			return nil, err
		}
		res.LifecycleState = "active"
	}
	seq, err := s.change(ctx, tx, c, rid, "created")
	if err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, c, EventCreated, rid, map[string]any{"revision_id": rev.ID, "revision_sequence": int64(1),
		"resource_type": d.Type, "scope": in.ExpectedScope, "lifecycle_state": res.LifecycleState, "trust_level": trust,
		"content_hash": rev.ContentHash, "effective_tier": int64(prof.EffectiveTier)}); err != nil {
		return nil, err
	}
	return &MutationResult{ResourceID: rid, RevisionID: rev.ID, RevisionSequence: 1, LifecycleState: res.LifecycleState,
		TrustLevel: trust, EffectiveTier: prof.EffectiveTier, ChangeSequence: seq, Warnings: nonNilWarnings(warns)}, nil
}

func nonNilWarnings(w []Warning) []Warning {
	if w == nil {
		return []Warning{}
	}
	return w
}

// writeRevision validates graph constraints and stores an immutable revision
// with its dependencies, attachment references, index row and collection
// membership. The current-revision pointer is moved by the caller.
func (s *Service) writeRevision(ctx context.Context, tx *storage.Tx, c Caller, res *storage.Resource, parent *string, seq int64,
	d *Document, prof Profile, warns []Warning, reason string) (*storage.Revision, error) {
	for i, dep := range d.Dependencies {
		if dep.ResourceID == res.ID {
			return nil, errs.New(errs.ResourceDependencyCycle, "a resource cannot depend on itself").
				WithDetails(map[string]any{"path": fmt.Sprintf("$.dependencies[%d]", i)})
		}
	}
	if err := detectCycle(ctx, tx.Q, res.ID, d); err != nil {
		return nil, err
	}
	for i, at := range d.Attachments {
		b, err := tx.GetBlob(ctx, at.SHA256)
		if err != nil {
			return nil, err
		}
		if b == nil || b.StorageState != "available" || b.SizeBytes != at.Size {
			return nil, errs.New(errs.ResourceDependencyFailure, "attachment content is not available in managed storage").
				WithDetails(map[string]any{"path": fmt.Sprintf("$.attachments[%d]", i)})
		}
	}
	incoming := int64(len(d.Canonical))
	for _, at := range d.Attachments {
		incoming += at.Size
	}
	if err := s.checkQuota(ctx, tx, c, res, incoming); err != nil {
		return nil, err
	}
	for i, m := range d.Members {
		if m.ResourceID == res.ID {
			return nil, errs.New(errs.ResourceDependencyCycle, "a collection cannot contain itself").
				WithDetails(map[string]any{"path": fmt.Sprintf("$.payload.collection.members[%d]", i)})
		}
		if !s.readable(ctx, tx.Q, c, m.ResourceID).Allowed() {
			return nil, errs.New(errs.ResourceDependencyFailure, "collection member is unavailable").
				WithDetails(map[string]any{"path": fmt.Sprintf("$.payload.collection.members[%d].resource_id", i)})
		}
	}
	retrieval, err := json.Marshal(prof)
	if err != nil {
		return nil, errs.Wrap(errs.SystemInternal, "", err)
	}
	var report *string
	if len(warns) > 0 {
		b, _ := json.Marshal(map[string]any{"warnings": warns})
		r := string(b)
		report = &r
	}
	sum := sha256.Sum256(d.Canonical)
	content := string(d.Canonical)
	rev := &storage.Revision{ID: ids.NewAt(tx.Now()), ResourceID: res.ID, Sequence: seq, ParentRevisionID: parent,
		SchemaVersion: FormatVersion, ResourceVersion: d.Version, ContentFormat: "json", ContentJSON: &content,
		ContentHash: hex.EncodeToString(sum[:]), ContentSize: int64(len(d.Canonical)), RetrievalJSON: string(retrieval),
		CreatedBy: c.Subject.PrincipalID, ChangeReason: reason, ValidationStatus: "valid", ValidationReportJSON: report}
	if err := tx.InsertRevision(ctx, rev); err != nil {
		return nil, err
	}
	deps := make([]storage.Dependency, 0, len(d.Dependencies))
	for _, dep := range d.Dependencies {
		typ := "optional"
		if dep.Required {
			typ = "required"
		}
		deps = append(deps, storage.Dependency{RevisionID: rev.ID, ResourceID: res.ID, TargetResourceID: dep.ResourceID, Type: typ,
			VersionConstraint: dep.VersionConstraint, PublisherID: dep.PublisherID, PinnedRevisionID: dep.PinnedRevisionID})
	}
	if err := tx.InsertDependencies(ctx, deps); err != nil {
		return nil, err
	}
	for _, at := range d.Attachments {
		if err := tx.InsertBlobRef(ctx, rev.ID, at.SHA256, at.Name, at.MediaType, at.Required); err != nil {
			return nil, err
		}
	}
	if d.Type == "collection" {
		ids, req := make([]string, len(d.Members)), make([]bool, len(d.Members))
		for i, m := range d.Members {
			ids[i], req[i] = m.ResourceID, m.Required
		}
		if err := tx.ReplaceCollectionMembers(ctx, res.ID, ids, req); err != nil {
			return nil, err
		}
	}
	var category *string
	if d.Rule != nil {
		cat := "standing_rule"
		category = &cat
	}
	if err := tx.UpsertIndex(ctx, &storage.IndexEntry{ResourceID: res.ID, RevisionID: rev.ID, Name: d.Name, NameFold: rules.Fold(d.Name),
		Category: category, Tags: d.Tags, Tier: prof.EffectiveTier, Priority: prof.Priority, ContentSize: rev.ContentSize,
		Terms: Terms(d, prof)}); err != nil {
		return nil, err
	}
	return rev, nil
}

// detectCycle rejects a revision whose dependencies or static collection
// members lead back to the resource itself (RPS §7.7, §8). Traversal follows
// current revisions and is bounded.
func detectCycle(ctx context.Context, q storage.Q, self string, d *Document) error {
	walk := func(start []string, next func(string) ([]string, error), what string) error {
		seen := map[string]bool{}
		queue := append([]string(nil), start...)
		for len(queue) > 0 {
			id := queue[0]
			queue = queue[1:]
			if id == self {
				return errs.New(errs.ResourceDependencyCycle, what+" cycle").WithDetails(map[string]any{"path": "$"})
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			if len(seen) > maxGraphNodes {
				return errs.New(errs.ResourceDependencyFailure, what+" graph exceeds the traversal limit").
					WithDetails(map[string]any{"limit": int64(maxGraphNodes)})
			}
			n, err := next(id)
			if err != nil {
				return err
			}
			queue = append(queue, n...)
		}
		return nil
	}
	var depTargets []string
	for _, dep := range d.Dependencies {
		depTargets = append(depTargets, dep.ResourceID)
	}
	err := walk(depTargets, func(id string) ([]string, error) {
		r, err := q.GetResource(ctx, id)
		if err != nil || r == nil || r.CurrentRevisionID == nil {
			return nil, err
		}
		ds, err := q.DependenciesOfRevision(ctx, *r.CurrentRevisionID)
		out := make([]string, 0, len(ds))
		for _, x := range ds {
			out = append(out, x.TargetResourceID)
		}
		return out, err
	}, "dependency")
	if err != nil {
		return err
	}
	var members []string
	for _, m := range d.Members {
		members = append(members, m.ResourceID)
	}
	return walk(members, func(id string) ([]string, error) { return q.CollectionMembers(ctx, id) }, "collection")
}

// UpdateInput are resource.update parameters.
type UpdateInput struct {
	ResourceID         string
	ExpectedRevisionID string
	Document           any
	Retrieval          any
	ChangeReason       string
}

func conflict(current *string) error {
	d := map[string]any{"current_revision_id": nil}
	if current != nil {
		d["current_revision_id"] = *current
	}
	return errs.New(errs.ResourceRevisionConflict, "the resource has a different current revision").WithDetails(d)
}

// Update creates a new immutable revision and moves the current pointer by
// compare-and-swap (API §9.2, ARCH §7).
func (s *Service) Update(ctx context.Context, tx *storage.Tx, c Caller, in UpdateInput) (*MutationResult, error) {
	if !IsUUIDv7(in.ResourceID) {
		return nil, invalidParam("resource_id")
	}
	if !IsUUIDv7(in.ExpectedRevisionID) {
		return nil, invalidParam("expected_revision_id")
	}
	if err := reasonText(in.ChangeReason, "change_reason"); err != nil {
		return nil, err
	}
	if err := s.require(ctx, tx.Q, c, authorization.Request{Permission: "resource.revise", ResourceID: in.ResourceID}); err != nil {
		return nil, err
	}
	res, err := tx.GetResource(ctx, in.ResourceID)
	if err != nil {
		return nil, err
	}
	if res.CurrentRevisionID == nil || *res.CurrentRevisionID != in.ExpectedRevisionID {
		return nil, conflict(res.CurrentRevisionID)
	}
	d, err := s.validator().Parse(in.Document)
	if err != nil {
		return nil, err
	}
	if d.Type != res.Type {
		return nil, toWire(bad("$.resource.type", "cannot change from the resource's registered type"))
	}
	// A person editing directly vouches for the content; an agent edit makes
	// it untrusted again, so an agent can never rewrite trusted (for example
	// Tier 1) content and keep its trust.
	trust := res.TrustLevel
	if c.Subject.AgentInstanceID != "" {
		trust = "untrusted"
	} else if trustRank[trust] < trustRank["locally_trusted"] {
		trust = "locally_trusted"
	}
	prof, warns, err := BuildProfile(d, in.Retrieval, trust)
	if err != nil {
		return nil, err
	}
	maxSeq, err := tx.MaxRevisionSequence(ctx, res.ID)
	if err != nil {
		return nil, err
	}
	if usableStates[res.LifecycleState] {
		// Keep the activation invariant: an active resource's current
		// revision always has resolvable required dependencies.
		if err := s.checkActivation(ctx, tx.Q, c, d); err != nil {
			return nil, err
		}
	}
	rev, err := s.writeRevision(ctx, tx, c, res, res.CurrentRevisionID, maxSeq+1, d, prof, warns, in.ChangeReason)
	if err != nil {
		return nil, err
	}
	if err := tx.SetCurrentRevision(ctx, res.ID, rev.ID, &in.ExpectedRevisionID, c.Subject.PrincipalID); err != nil {
		return nil, err
	}
	if trust != res.TrustLevel {
		if err := tx.SetTrustLevel(ctx, res.ID, trust, c.Subject.PrincipalID); err != nil {
			return nil, err
		}
	}
	seq, err := s.change(ctx, tx, c, res.ID, "updated")
	if err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, c, EventRevised, res.ID, map[string]any{"revision_id": rev.ID, "revision_sequence": rev.Sequence,
		"parent_revision_id": in.ExpectedRevisionID, "content_hash": rev.ContentHash, "trust_level": trust,
		"previous_trust_level": res.TrustLevel, "effective_tier": int64(prof.EffectiveTier)}); err != nil {
		return nil, err
	}
	return &MutationResult{ResourceID: res.ID, RevisionID: rev.ID, RevisionSequence: rev.Sequence, LifecycleState: res.LifecycleState,
		TrustLevel: trust, EffectiveTier: prof.EffectiveTier, ChangeSequence: seq, Warnings: nonNilWarnings(warns)}, nil
}

// TrustChangeInput are resource.trust_change parameters. A person changes the trust
// level of a resource they own or administer; an agent can never do this.
type TrustChangeInput struct {
	ResourceID         string
	ExpectedRevisionID string
	NewTrust           string
	Reason             string
}

// TrustChange changes a resource's trust level. A person must hold
// resource.trust_change on the resource. An agent can never change trust.
// Organization-owned resources are OrgControlled: only an organization process
// can change their trust (R-22). The change is audited.
func (s *Service) TrustChange(ctx context.Context, tx *storage.Tx, c Caller, in TrustChangeInput) (*MutationResult, error) {
	if !IsUUIDv7(in.ResourceID) {
		return nil, invalidParam("resource_id")
	}
	if !IsUUIDv7(in.ExpectedRevisionID) {
		return nil, invalidParam("expected_revision_id")
	}
	if c.Subject.AgentInstanceID != "" {
		return nil, errs.New(errs.PermissionDenied, "An agent cannot change a resource's trust level.")
	}
	valid := false
	for _, t := range TrustLevels {
		valid = valid || t == in.NewTrust
	}
	if !valid {
		return nil, invalidParam("new_trust")
	}
	if err := reasonText(in.Reason, "reason"); err != nil {
		return nil, err
	}
	res, err := tx.GetResource(ctx, in.ResourceID)
	if err != nil {
		return nil, err
	}
	if err := s.require(ctx, tx.Q, c, authorization.Request{Permission: "resource.change_trust", ResourceID: in.ResourceID}); err != nil {
		return nil, err
	}
	// Organization-owned resources are OrgControlled (R-22).
	if res.OrganizationID != nil {
		return nil, errs.New(errs.PermissionDenied, "Organization-owned resources cannot have their trust changed locally.").
			WithDetails(map[string]any{"reason": "org_controlled"})
	}
	if res.CurrentRevisionID == nil || *res.CurrentRevisionID != in.ExpectedRevisionID {
		return nil, conflict(res.CurrentRevisionID)
	}
	if in.NewTrust == res.TrustLevel {
		return nil, errs.New(errs.ResourceInvalidState, "the resource already has this trust level.")
	}
	rev, err := tx.GetRevision(ctx, *res.CurrentRevisionID)
	if err != nil {
		return nil, err
	}
	tier, err := s.setTrust(ctx, tx, c, res, rev, in.NewTrust)
	if err != nil {
		return nil, err
	}
	seq, err := s.change(ctx, tx, c, res.ID, "updated")
	if err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, c, EventTrustChanged, res.ID, map[string]any{
		"previous_trust_level": res.TrustLevel, "new_trust_level": in.NewTrust,
		"reason": in.Reason, "revision_id": res.CurrentRevisionID, "effective_tier": int64(tier)}); err != nil {
		return nil, err
	}
	return &MutationResult{ResourceID: res.ID, RevisionID: *res.CurrentRevisionID, RevisionSequence: rev.Sequence,
		LifecycleState: res.LifecycleState, TrustLevel: in.NewTrust, EffectiveTier: tier,
		ChangeSequence: seq, Warnings: []Warning{}}, nil
}

// setTrust stores a new trust level and re-derives the indexed tier from the
// revision's declared tier, so raising trust makes a declared Tier 1 effective
// and lowering it demotes the resource again (EffectiveTierFor).
func (s *Service) setTrust(ctx context.Context, tx *storage.Tx, c Caller, res *storage.Resource, rev *storage.Revision, trust string) (int, error) {
	var prof Profile
	if err := json.Unmarshal([]byte(rev.RetrievalJSON), &prof); err != nil {
		return 0, errs.Wrap(errs.DBIntegrityFailure, "retrieval profile is corrupt", err)
	}
	if err := tx.SetTrustLevel(ctx, res.ID, trust, c.Subject.PrincipalID); err != nil {
		return 0, err
	}
	tier := EffectiveTierFor(prof.Tier, trust)
	if err := tx.SetIndexTier(ctx, res.ID, tier); err != nil {
		return 0, err
	}
	return tier, nil
}

// SetStateInput are resource.set_state parameters.
type SetStateInput struct {
	ResourceID         string
	ExpectedRevisionID string
	NewState           string
	Reason             string
}

// RejectedTransition is returned for invalid lifecycle transitions. The
// transaction rolls back; the caller records the rejection with
// AuditRejected (ARCH §6.3: "rejected and audited").
type RejectedTransition struct {
	ResourceID, From, To string
	wire                 error
}

func (r *RejectedTransition) Error() string { return r.wire.Error() }

// Unwrap exposes the wire error (CORE.RESOURCE.INVALID_STATE).
func (r *RejectedTransition) Unwrap() error { return r.wire }

// SetState applies an authorized lifecycle transition (API §9.3).
func (s *Service) SetState(ctx context.Context, tx *storage.Tx, c Caller, in SetStateInput) (*MutationResult, error) {
	if !IsUUIDv7(in.ResourceID) {
		return nil, invalidParam("resource_id")
	}
	if !IsUUIDv7(in.ExpectedRevisionID) {
		return nil, invalidParam("expected_revision_id")
	}
	valid := false
	for _, st := range LifecycleStates {
		valid = valid || st == in.NewState
	}
	if !valid {
		return nil, invalidParam("new_state")
	}
	if err := reasonText(in.Reason, "reason"); err != nil {
		return nil, err
	}
	res, err := tx.GetResource(ctx, in.ResourceID)
	if err != nil {
		return nil, err
	}
	perm := ""
	if res != nil {
		perm = TransitionPermission(res.LifecycleState, in.NewState)
	}
	if perm == "" {
		// Unknown resources and invalid transitions: a caller who cannot read
		// the resource learns nothing (CORE.RESOURCE.NOT_FOUND).
		if err := s.require(ctx, tx.Q, c, authorization.Request{Permission: "resource.read", ResourceID: in.ResourceID}); err != nil {
			return nil, err
		}
		if res == nil {
			return nil, errs.New(errs.ResourceNotFound, "resource not found")
		}
		return nil, &RejectedTransition{ResourceID: res.ID, From: res.LifecycleState, To: in.NewState,
			wire: errs.New(errs.ResourceInvalidState, "the lifecycle transition is not permitted").
				WithDetails(map[string]any{"from_state": res.LifecycleState, "to_state": in.NewState})}
	}
	if err := s.require(ctx, tx.Q, c, authorization.Request{Permission: perm, ResourceID: in.ResourceID}); err != nil {
		return nil, err
	}
	if res.CurrentRevisionID == nil || *res.CurrentRevisionID != in.ExpectedRevisionID {
		return nil, conflict(res.CurrentRevisionID)
	}
	rev, err := tx.GetRevision(ctx, *res.CurrentRevisionID)
	if err != nil {
		return nil, err
	}
	var prof Profile
	_ = json.Unmarshal([]byte(rev.RetrievalJSON), &prof)
	if in.NewState == "active" {
		if rev.ValidationStatus != "valid" || rev.ContentJSON == nil {
			return nil, errs.New(errs.ResourceInvalidState, "the current revision is not valid for activation")
		}
		d, err := s.validator().ParseStored(*rev.ContentJSON)
		if err != nil {
			return nil, errs.New(errs.ResourceInvalidState, "the current revision no longer validates").
				WithDetails(map[string]any{"reason": "revalidation_failed"})
		}
		if err := s.checkActivation(ctx, tx.Q, c, d); err != nil {
			return nil, err
		}
	}
	if err := tx.SetLifecycleState(ctx, res.ID, in.NewState, &in.ExpectedRevisionID, c.Subject.PrincipalID); err != nil {
		return nil, err
	}
	ct := "updated"
	if in.NewState == "deleted" {
		ct = "deleted"
	}
	seq, err := s.change(ctx, tx, c, res.ID, ct)
	if err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, c, EventStateChanged, res.ID, map[string]any{"from_state": res.LifecycleState, "to_state": in.NewState,
		"permission": perm, "revision_id": rev.ID, "reason": in.Reason}); err != nil {
		return nil, err
	}
	trust, tier := res.TrustLevel, EffectiveTierFor(prof.Tier, res.TrustLevel)
	if in.NewState == "active" && approves(c, res) {
		// Approval (R-27, Standing Rules Database parity): a person activating
		// untrusted local content vouches for it, so it becomes a full rule at
		// its declared tier. An agent activating content is never approval.
		if tier, err = s.setTrust(ctx, tx, c, res, rev, "locally_trusted"); err != nil {
			return nil, err
		}
		trust = "locally_trusted"
		if err := s.audit(ctx, tx, c, EventTrustChanged, res.ID, map[string]any{
			"previous_trust_level": res.TrustLevel, "new_trust_level": trust,
			"reason": "approved", "revision_id": rev.ID, "effective_tier": int64(tier)}); err != nil {
			return nil, err
		}
	}
	return &MutationResult{ResourceID: res.ID, RevisionID: rev.ID, RevisionSequence: rev.Sequence, LifecycleState: in.NewState,
		TrustLevel: trust, EffectiveTier: tier, ChangeSequence: seq, Warnings: []Warning{}}, nil
}

// approves reports whether activating res by c is an approval: a direct
// person (never an agent session) activating an untrusted, locally owned
// draft (a proposal, as in the Standing Rules Database pending queue).
// Reactivating inactive content is not approval, so trust a person lowered
// deliberately is never silently restored. Organization content is never
// approved locally (R-22).
func approves(c Caller, res *storage.Resource) bool {
	return c.Subject.AgentInstanceID == "" && res.LifecycleState == "draft" &&
		res.TrustLevel == "untrusted" && res.OrganizationID == nil
}

// AuditRejected records a rejected transition in its own transaction.
func (s *Service) AuditRejected(ctx context.Context, db *storage.DB, c Caller, r *RejectedTransition) error {
	return db.WithTx(ctx, func(tx *storage.Tx) error {
		reason := string(errs.ResourceInvalidState)
		tt := "resource"
		return tx.AppendAudit(ctx, &storage.AuditEvent{EventType: EventInvalidRejected, ActorPrincipalID: c.actor(),
			MachineID: &c.Subject.MachineID, AgentInstanceID: c.optAgent(), TargetType: &tt, TargetID: &r.ResourceID,
			Result: "denied", ReasonCode: &reason, CorrelationID: c.optCorrelation(),
			Details: map[string]any{"from_state": r.From, "to_state": r.To}})
	})
}

// checkActivation verifies that every required dependency and required
// static collection member resolves (RPS §8 "Required dependencies must
// resolve before activation").
func (s *Service) checkActivation(ctx context.Context, q storage.Q, c Caller, d *Document) error {
	for i, r := range s.resolve(ctx, q, c, d.Dependencies) {
		if r.Required && r.Status != StatusResolved {
			return errs.New(errs.ResourceDependencyFailure, "a required dependency does not resolve").
				WithDetails(map[string]any{"path": fmt.Sprintf("$.dependencies[%d]", i), "status": r.Status})
		}
	}
	for i, m := range d.Members {
		if !m.Required {
			continue
		}
		dec := s.readable(ctx, q, c, m.ResourceID)
		ok := dec.Allowed()
		if ok {
			r, err := q.GetResource(ctx, m.ResourceID)
			if err != nil {
				return err
			}
			ok = r != nil && usableStates[r.LifecycleState]
		}
		if !ok {
			return errs.New(errs.ResourceDependencyFailure, "a required collection member is not active").
				WithDetails(map[string]any{"path": fmt.Sprintf("$.payload.collection.members[%d]", i)})
		}
	}
	return nil
}

// Dependency resolution statuses.
const (
	StatusResolved        = "resolved"
	StatusMissing         = "missing" // absent or not readable by the caller
	StatusUnavailable     = "unavailable"
	StatusVersionMismatch = "version_mismatch"
	StatusPublisher       = "publisher_mismatch"
	StatusPinnedMismatch  = "pinned_revision_mismatch"
)

// Resolution is one resolved dependency (API §9.5).
type Resolution struct {
	ResourceID         string  `json:"resource_id"`
	Required           bool    `json:"required"`
	VersionConstraint  string  `json:"version_constraint"`
	PublisherID        *string `json:"publisher_id"`
	PinnedRevisionID   *string `json:"pinned_revision_id"`
	Status             string  `json:"status"`
	ResolvedRevisionID *string `json:"resolved_revision_id"`
	ResolvedVersion    *string `json:"resolved_version"`
	Deprecated         bool    `json:"deprecated"`
}

// publisherOf reads publisher.id from stored canonical content.
func publisherOf(rev *storage.Revision) string {
	if rev == nil || rev.ContentJSON == nil {
		return ""
	}
	t, err := canonjson.Decode([]byte(*rev.ContentJSON), 0)
	if err != nil {
		return ""
	}
	m, _ := t.(map[string]any)
	r, _ := m["resource"].(map[string]any)
	p, _ := r["publisher"].(map[string]any)
	id, _ := p["id"].(string)
	return id
}

// resolve resolves direct dependencies against local state only; nothing is
// fetched from the network (API §9.5). Transitive validity follows from the
// activation invariant: an active target's own required dependencies
// resolved when it was activated or revised.
func (s *Service) resolve(ctx context.Context, q storage.Q, c Caller, deps []Dependency) []Resolution {
	out := make([]Resolution, 0, len(deps))
	for _, dep := range deps {
		r := Resolution{ResourceID: dep.ResourceID, Required: dep.Required, VersionConstraint: dep.VersionConstraint,
			PublisherID: dep.PublisherID, PinnedRevisionID: dep.PinnedRevisionID, Status: StatusMissing}
		out = append(out, r)
		ri := &out[len(out)-1]
		dec := s.readable(ctx, q, c, dep.ResourceID)
		if !dec.Allowed() {
			if dec.Outcome == authorization.ResourceUnavailable && dec.GrantID != "" {
				ri.Status = StatusUnavailable // readable in principle, but quarantined/deleted
			}
			continue
		}
		t, err := q.GetResource(ctx, dep.ResourceID)
		if err != nil || t == nil || t.CurrentRevisionID == nil {
			continue
		}
		if !usableStates[t.LifecycleState] {
			ri.Status = StatusUnavailable
			continue
		}
		ri.Deprecated = t.LifecycleState == "deprecated"
		revID := *t.CurrentRevisionID
		if dep.PinnedRevisionID != nil {
			revID = *dep.PinnedRevisionID
		}
		rev, err := q.GetRevision(ctx, revID)
		if err != nil || rev == nil || rev.ResourceID != t.ID {
			ri.Status = StatusPinnedMismatch
			continue
		}
		if dep.PublisherID != nil && publisherOf(rev) != *dep.PublisherID {
			ri.Status = StatusPublisher
			continue
		}
		if !semver.SatisfiesString(rev.ResourceVersion, dep.VersionConstraint) {
			ri.Status = StatusVersionMismatch
			continue
		}
		ri.Status, ri.ResolvedRevisionID, ri.ResolvedVersion = StatusResolved, &rev.ID, &rev.ResourceVersion
	}
	return out
}

// ResolveResult is the resource.resolve_dependencies data object.
type ResolveResult struct {
	ResourceID           string       `json:"resource_id"`
	RevisionID           string       `json:"revision_id"`
	Status               string       `json:"status"`
	Dependencies         []Resolution `json:"dependencies"`
	MissingRequiredCount int          `json:"missing_required_count"`
	MissingOptionalCount int          `json:"missing_optional_count"`
	Warnings             []string     `json:"warnings"`
}

// ResolveDependencies resolves a revision's declared dependencies.
func (s *Service) ResolveDependencies(ctx context.Context, q storage.Q, c Caller, resourceID string, revisionID *string) (*ResolveResult, error) {
	res, rev, err := s.target(ctx, q, c, resourceID, revisionID)
	if err != nil {
		return nil, err
	}
	stored, err := q.DependenciesOfRevision(ctx, rev.ID)
	if err != nil {
		return nil, err
	}
	deps := make([]Dependency, 0, len(stored))
	for _, d := range stored {
		deps = append(deps, Dependency{ResourceID: d.TargetResourceID, PublisherID: d.PublisherID, VersionConstraint: d.VersionConstraint,
			Required: d.Type == "required", PinnedRevisionID: d.PinnedRevisionID})
	}
	out := &ResolveResult{ResourceID: res.ID, RevisionID: rev.ID, Status: "resolved", Dependencies: s.resolve(ctx, q, c, deps), Warnings: []string{}}
	for _, r := range out.Dependencies {
		switch {
		case r.Status != StatusResolved && r.Required:
			out.MissingRequiredCount++
		case r.Status != StatusResolved:
			out.MissingOptionalCount++
		case r.Deprecated:
			out.Warnings = append(out.Warnings, "dependency_deprecated:"+r.ResourceID)
		}
	}
	switch {
	case out.MissingRequiredCount > 0:
		out.Status = "unresolved"
	case out.MissingOptionalCount > 0:
		out.Status = "resolved_with_missing_optional"
	}
	return out, nil
}

// target authorizes resource.read and returns the resource and the current
// or requested revision.
func (s *Service) target(ctx context.Context, q storage.Q, c Caller, resourceID string, revisionID *string) (*storage.Resource, *storage.Revision, error) {
	if !IsUUIDv7(resourceID) {
		return nil, nil, invalidParam("resource_id")
	}
	if revisionID != nil && !IsUUIDv7(*revisionID) {
		return nil, nil, invalidParam("revision_id")
	}
	if err := s.require(ctx, q, c, authorization.Request{Permission: "resource.read", ResourceID: resourceID}); err != nil {
		return nil, nil, err
	}
	res, err := q.GetResource(ctx, resourceID)
	if err != nil {
		return nil, nil, err
	}
	if res == nil || res.CurrentRevisionID == nil {
		return nil, nil, errs.New(errs.ResourceNotFound, "resource not found")
	}
	id := *res.CurrentRevisionID
	if revisionID != nil {
		id = *revisionID
	}
	rev, err := q.GetRevision(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if rev == nil || rev.ResourceID != res.ID {
		return nil, nil, errs.New(errs.ResourceRevisionNotFound, "revision not found for this resource")
	}
	return res, rev, nil
}

func (s *Service) change(ctx context.Context, tx *storage.Tx, c Caller, id, typ string) (int64, error) {
	gen, _, err := tx.Generations(ctx)
	if err != nil {
		return 0, err
	}
	return tx.AppendChange(ctx, "resource", id, typ, gen, c.optCorrelation())
}

func (s *Service) audit(ctx context.Context, tx *storage.Tx, c Caller, event, id string, details map[string]any) error {
	tt := "resource"
	return tx.AppendAudit(ctx, &storage.AuditEvent{EventType: event, ActorPrincipalID: c.actor(), MachineID: &c.Subject.MachineID,
		AgentInstanceID: c.optAgent(), TargetType: &tt, TargetID: &id, Result: "success", CorrelationID: c.optCorrelation(),
		Details: details})
}
