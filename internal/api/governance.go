package api

import (
	"context"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/evaluation"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Feature identifiers for the governance methods (API §11-15, §6).
const (
	FeatureAcknowledgment = "acknowledgment"
	FeaturePolicy         = "policy.read"
	FeatureChanges        = "changes.read"
	FeatureAudit          = "audit.read"
	FeatureMaintenance    = "maintenance.health"
)

func (s *Server) registerGovernance() {
	for _, m := range []*Method{
		{Name: "acknowledgment.get_status", Feature: FeatureAcknowledgment, Timeout: TimeoutRetrieval, Fn: s.ackStatus},
		{Name: "acknowledgment.submit", Feature: FeatureAcknowledgment, Timeout: TimeoutMutation, Fn: s.ackSubmit},
		{Name: "policy.get_status", Feature: FeaturePolicy, Timeout: TimeoutRetrieval, Fn: s.policyStatus},
		{Name: "policy.get_requirements", Feature: FeaturePolicy, Timeout: TimeoutRetrieval, Fn: s.policyRequirements},
		{Name: "changes.get_since", Feature: FeatureChanges, Timeout: TimeoutRetrieval, Fn: s.changesSince},
		{Name: "audit.get_events", Feature: FeatureAudit, Timeout: TimeoutRetrieval, Fn: s.auditEvents},
		{Name: "maintenance.health_check", Feature: FeatureMaintenance, Timeout: TimeoutPackage, Fn: s.healthCheck},
	} {
		m.SelfAuthorized = true
		s.Register(m)
	}
}

// userScope authorizes a permission on the caller's own user scope and
// returns the human principal the request acts for.
func (s *Server) userScope(ctx context.Context, q storage.Q, sess *Session, req *protocol.Request, perm string) (string, error) {
	c := s.caller(sess, req)
	scope, err := s.svc().HumanScope(ctx, q, c)
	if err != nil {
		return "", err
	}
	if _, err := s.deps.Authz.Require(ctx, q, c.Subject, authorization.Request{Permission: perm, Scope: scope, CorrelationID: req.RequestID}); err != nil {
		return "", err
	}
	return scope.ID, nil
}

// ---- acknowledgments -------------------------------------------------------

// AckStatusResult is the acknowledgment.get_status response (API §11.1).
type AckStatusResult struct {
	Requirements []evaluation.RequirementState `json:"requirements"`
	Blocking     bool                          `json:"blocking"`
	// Determinable is false when requirements cannot be determined (no
	// verified policy source); an empty list then means "unknown", not
	// "none" (API §12.2).
	Determinable bool `json:"determinable"`
}

type emptyAckParams struct{}

func (s *Server) ackStatus(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p emptyAckParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	q := s.deps.DB.Read()
	human, err := s.userScope(ctx, q, sess, req, "acknowledgment.view")
	if err != nil {
		return nil, err
	}
	states, err := s.evaluator().RequirementStates(ctx, q, sess.Subject(s.deps.MachineID), human)
	// Requirements that cannot be determined (an enrolled installation with
	// no verified policy) are reported as unknown, never as none.
	unknown := errs.CodeOf(err) == errs.PolicyInvalid
	if err != nil && !unknown {
		return nil, err
	}
	if states == nil {
		states = []evaluation.RequirementState{}
	}
	out := &AckStatusResult{Requirements: states, Determinable: !unknown && (s.evaluator().HasRequirementSource() || !s.enrolled(ctx, q))}
	for _, st := range states {
		out.Blocking = out.Blocking || st.Blocking
	}
	return out, nil
}

// enrolled reports whether an organization is enrolled.
func (s *Server) enrolled(ctx context.Context, q storage.Q) bool {
	ps, err := q.GetPolicyState(ctx)
	return err != nil || (ps != nil && ps.OrganizationID != nil)
}

type ackEvidence struct {
	Type        string  `json:"type"`
	HostEventID *string `json:"host_event_id"`
}

type ackSubmitParams struct {
	RequirementID string      `json:"requirement_id"`
	RevisionID    *string     `json:"revision_id"`
	Evidence      ackEvidence `json:"evidence"`
}

// AckSubmitResult is the acknowledgment.submit response (API §11.2).
type AckSubmitResult struct {
	AcknowledgmentID   string `json:"acknowledgment_id"`
	VerificationStatus string `json:"verification_status"`
	RequirementStatus  string `json:"requirement_status"`
}

// Evidence types (API §11.2).
const (
	EvidenceInteractiveLocal = "interactive_local"
	EvidenceHostVerified     = "host_verified_user_action"
	EvidenceHostReported     = "host_reported"
)

func (s *Server) ackSubmit(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p ackSubmitParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	if p.RequirementID == "" || len(p.RequirementID) > 256 {
		return nil, invalidField("requirement_id")
	}
	if p.RevisionID != nil && !ids.IsUUID(*p.RevisionID) {
		return nil, invalidField("revision_id")
	}
	switch p.Evidence.Type {
	case EvidenceInteractiveLocal, EvidenceHostVerified, EvidenceHostReported:
	default:
		return nil, invalidField("evidence.type")
	}
	if p.Evidence.HostEventID != nil && (*p.Evidence.HostEventID == "" || len(*p.Evidence.HostEventID) > 256) {
		return nil, invalidField("evidence.host_event_id")
	}
	return s.mutate(ctx, sess, req, func(tx *storage.Tx) (any, error) {
		human, err := s.userScope(ctx, tx.Q, sess, req, "acknowledgment.record")
		if err != nil {
			return nil, err
		}
		sub := sess.Subject(s.deps.MachineID)
		r, err := s.evaluator().Requirement(ctx, tx.Q, sub, human, p.RequirementID)
		if err != nil {
			return nil, err
		}
		if r == nil || r.Rescinded || (r.RevisionID != nil && (p.RevisionID == nil || *p.RevisionID != *r.RevisionID)) {
			return nil, errs.New(errs.AckInvalid, "The acknowledgment does not match an applicable requirement.")
		}
		// Only the host's ability to establish the user action counts as
		// verification; a client cannot assert its own verification (API §11.2).
		verified := false
		var agent *string
		if sub.AgentInstanceID != "" {
			agent = &sub.AgentInstanceID
			ai, err := tx.Q.GetAgentInstance(ctx, sub.AgentInstanceID)
			if err != nil {
				return nil, err
			}
			verified = ai != nil && ai.CapabilityLevel >= 2 && p.Evidence.Type == EvidenceHostVerified && p.Evidence.HostEventID != nil
		} else {
			verified = p.Evidence.Type == EvidenceInteractiveLocal
		}
		status := "unverified"
		if verified {
			status = "verified"
		}
		ev := map[string]any{}
		if p.Evidence.HostEventID != nil {
			ev["host_event_id"] = *p.Evidence.HostEventID
		}
		id := ids.New()
		a := &storage.Acknowledgment{ID: id, RequirementID: p.RequirementID, ResourceID: r.ResourceID, RevisionID: p.RevisionID, PrincipalID: human,
			AgentInstanceID: agent, AcknowledgedAt: clock.Format(tx.Now()), EvidenceType: p.Evidence.Type, Evidence: ev, VerificationStatus: status}
		if err := tx.InsertAcknowledgment(ctx, a); err != nil {
			return nil, err
		}
		tt, reason := "acknowledgment", p.RequirementID
		corr := req.RequestID
		if err := tx.AppendAudit(ctx, &storage.AuditEvent{ID: ids.New(), ActorPrincipalID: &sub.PrincipalID, MachineID: &sub.MachineID, AgentInstanceID: agent,
			EventType: "acknowledgment.submitted", TargetType: &tt, TargetID: &id, Result: "success", ReasonCode: &reason, CorrelationID: &corr,
			Details: map[string]any{"requirement_id": p.RequirementID, "verification_status": status, "evidence_type": p.Evidence.Type}}); err != nil {
			return nil, err
		}
		acks, err := tx.Q.AcknowledgmentsOf(ctx, human, p.RequirementID)
		if err != nil {
			return nil, err
		}
		st := evaluation.EvaluateAcknowledgment(*r, acks, tx.Now())
		rs := st.State
		if !st.Blocking {
			rs = "satisfied"
		}
		return &AckSubmitResult{AcknowledgmentID: id, VerificationStatus: status, RequirementStatus: rs}, nil
	})
}

// ---- policy ---------------------------------------------------------------

// PolicyStatusResult is the policy.get_status response (API §12.1). No
// signing material is ever returned.
type PolicyStatusResult struct {
	EnrollmentStatus    string  `json:"enrollment_status"`
	OrganizationID      *string `json:"organization_id"`
	ActiveSequence      int64   `json:"active_sequence"`
	PolicyGeneration    int64   `json:"policy_generation"`
	LastVerifiedAt      *string `json:"last_verified_at"`
	FreshnessDeadline   *string `json:"freshness_deadline"`
	VerificationStatus  string  `json:"verification_status"`
	SyncRequired        bool    `json:"sync_required"`
	WithinOfflinePeriod bool    `json:"within_offline_period"`
}

func (s *Server) policyState(ctx context.Context, q storage.Q) (*PolicyStatusResult, error) {
	ps, err := q.GetPolicyState(ctx)
	if err != nil {
		return nil, err
	}
	out := &PolicyStatusResult{EnrollmentStatus: "not_enrolled", VerificationStatus: "not_applicable", WithinOfflinePeriod: true}
	if ps == nil {
		return out, nil
	}
	out.PolicyGeneration = ps.PolicyGeneration
	if ps.OrganizationID == nil {
		return out, nil
	}
	out.EnrollmentStatus, out.OrganizationID = "enrolled", ps.OrganizationID
	out.ActiveSequence, out.LastVerifiedAt, out.FreshnessDeadline = ps.ActiveSequence, ps.LastVerifiedAt, ps.FreshnessDeadline
	out.VerificationStatus = "none"
	if ps.ActiveBundleID != nil && ps.LastVerifiedAt != nil {
		out.VerificationStatus = "verified"
	}
	out.WithinOfflinePeriod = false
	if ps.FreshnessDeadline != nil {
		if d, err := clock.ParseStrict(*ps.FreshnessDeadline); err == nil && s.deps.DB.Clock().Now().Before(d) {
			out.WithinOfflinePeriod = true
		}
	}
	out.SyncRequired = !out.WithinOfflinePeriod
	return out, nil
}

func (s *Server) policyStatus(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p emptyAckParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	q := s.deps.DB.Read()
	if _, err := s.userScope(ctx, q, sess, req, "policy.view"); err != nil {
		return nil, err
	}
	return s.policyState(ctx, q)
}

// PolicyRequirement is one applicable mandatory requirement (API §12.2).
type PolicyRequirement struct {
	Kind          string  `json:"kind"` // acknowledgment | policy_freshness
	RequirementID *string `json:"requirement_id"`
	State         string  `json:"state"`
	Blocking      bool    `json:"blocking"`
	ResourceID    *string `json:"resource_id"`
}

// PolicyRequirementsResult is the policy.get_requirements response. An empty
// list means "no restrictions" only when policy_evaluation is "complete".
type PolicyRequirementsResult struct {
	PolicyEvaluation string              `json:"policy_evaluation"` // complete | incomplete
	Reason           *string             `json:"reason"`
	Requirements     []PolicyRequirement `json:"requirements"`
	PolicyGeneration int64               `json:"policy_generation"`
	ChangeSequence   int64               `json:"change_sequence"`
}

func (s *Server) policyRequirements(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p emptyAckParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	q := s.deps.DB.Read()
	human, err := s.userScope(ctx, q, sess, req, "policy.view")
	if err != nil {
		return nil, err
	}
	st, err := s.policyState(ctx, q)
	if err != nil {
		return nil, err
	}
	out := &PolicyRequirementsResult{PolicyEvaluation: "complete", Requirements: []PolicyRequirement{}, PolicyGeneration: st.PolicyGeneration}
	if out.ChangeSequence, err = q.LatestChangeSequence(ctx); err != nil {
		return nil, err
	}
	incomplete := func(reason string) {
		out.PolicyEvaluation, out.Reason = "incomplete", &reason
	}
	if st.EnrollmentStatus == "enrolled" {
		switch {
		case st.VerificationStatus != "verified":
			incomplete("policy_not_verified")
		case st.SyncRequired:
			incomplete("policy_stale")
			out.Requirements = append(out.Requirements, PolicyRequirement{Kind: "policy_freshness", State: "sync_required", Blocking: true})
		case !s.evaluator().HasRequirementSource():
			incomplete("requirements_unavailable")
		}
	}
	states, err := s.evaluator().RequirementStates(ctx, q, sess.Subject(s.deps.MachineID), human)
	if errs.CodeOf(err) == errs.PolicyInvalid {
		if out.Reason == nil {
			incomplete("requirements_unavailable")
		}
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, x := range states {
		id := x.RequirementID
		out.Requirements = append(out.Requirements, PolicyRequirement{Kind: "acknowledgment", RequirementID: &id, State: x.State, Blocking: x.Blocking, ResourceID: x.ResourceID})
	}
	return out, nil
}

// ---- changes ---------------------------------------------------------------

// ChangeRecord is a committed change. entity_id is disclosed only for
// resources the caller may read or owns; everything else is redacted so the
// caller still learns that something changed (cache invalidation) without
// learning what (API §14).
type ChangeRecord struct {
	Sequence   int64   `json:"sequence"`
	EntityType string  `json:"entity_type"`
	EntityID   *string `json:"entity_id"`
	ChangeType string  `json:"change_type"`
	ChangedAt  string  `json:"changed_at"`
	Generation int64   `json:"generation"`
}

type changesParams struct {
	AfterSequence  int64 `json:"after_sequence"`
	MaximumResults *int  `json:"maximum_results"`
}

// ChangesResult is the changes.get_since response. When full_refresh is true
// the requested history is no longer available (or is ahead of Core): the
// client must discard caches and reload. last_sequence is the sequence to
// resume from.
type ChangesResult struct {
	Changes        []ChangeRecord `json:"changes"`
	LatestSequence int64          `json:"latest_sequence"`
	LastSequence   int64          `json:"last_sequence"`
	HasMore        bool           `json:"has_more"`
	FullRefresh    bool           `json:"full_refresh"`
}

func (s *Server) changesSince(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p changesParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	limit := 500
	if p.MaximumResults != nil {
		if limit = *p.MaximumResults; limit < 1 || limit > 1000 {
			return nil, invalidField("maximum_results")
		}
	}
	if p.AfterSequence < 0 {
		return nil, invalidField("after_sequence")
	}
	q := s.deps.DB.Read()
	human, err := s.userScope(ctx, q, sess, req, "resource.list")
	if err != nil {
		return nil, err
	}
	latest, err := q.LatestChangeSequence(ctx)
	if err != nil {
		return nil, err
	}
	oldest, err := q.OldestChangeSequence(ctx)
	if err != nil {
		return nil, err
	}
	out := &ChangesResult{Changes: []ChangeRecord{}, LatestSequence: latest, LastSequence: latest}
	if p.AfterSequence > latest || (oldest > 0 && p.AfterSequence < oldest-1) {
		out.FullRefresh = true
		return out, nil
	}
	rows, more, err := q.ChangesSince(ctx, p.AfterSequence, limit)
	if err != nil {
		return nil, err
	}
	c := s.caller(sess, req)
	out.LastSequence, out.HasMore = p.AfterSequence, more
	for _, ch := range rows {
		rec := ChangeRecord{Sequence: ch.Sequence, EntityType: ch.EntityType, ChangeType: ch.ChangeType, ChangedAt: ch.ChangedAt, Generation: ch.Generation}
		if ch.EntityType == "resource" {
			visible := s.svc().Readable(ctx, q, c, ch.EntityID)
			if !visible {
				if r, err := q.GetResource(ctx, ch.EntityID); err == nil && r != nil && r.OwnerPrincipalID == human {
					visible = true
				}
			}
			if visible {
				id := ch.EntityID
				rec.EntityID = &id
			}
		}
		out.Changes = append(out.Changes, rec)
		out.LastSequence = ch.Sequence
	}
	if !more {
		out.LastSequence = max(out.LastSequence, p.AfterSequence)
	}
	return out, nil
}

// ---- audit -----------------------------------------------------------------

type auditFilters struct {
	EventTypes []string `json:"event_types"`
	TargetID   *string  `json:"target_id"`
}

type auditParams struct {
	AfterSequence  int64         `json:"after_sequence"`
	MaximumResults *int          `json:"maximum_results"`
	Filters        *auditFilters `json:"filters"`
}

// AuditResult is the audit.get_events response. Records are read-only.
type AuditResult struct {
	Events       []*storage.AuditEvent `json:"events"`
	LastSequence int64                 `json:"last_sequence"`
	HasMore      bool                  `json:"has_more"`
}

func (s *Server) auditEvents(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p auditParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	limit := 100
	if p.MaximumResults != nil {
		if limit = *p.MaximumResults; limit < 1 || limit > 1000 {
			return nil, invalidField("maximum_results")
		}
	}
	if p.AfterSequence < 0 {
		return nil, invalidField("after_sequence")
	}
	f := storage.AuditFilter{AfterSequence: p.AfterSequence, Limit: limit + 1}
	if p.Filters != nil {
		if len(p.Filters.EventTypes) > 32 {
			return nil, invalidField("filters.event_types")
		}
		for _, t := range p.Filters.EventTypes {
			if len(t) < 3 || len(t) > 128 {
				return nil, invalidField("filters.event_types")
			}
		}
		if p.Filters.TargetID != nil && (*p.Filters.TargetID == "" || len(*p.Filters.TargetID) > 128) {
			return nil, invalidField("filters.target_id")
		}
		f.EventTypes, f.TargetID = p.Filters.EventTypes, p.Filters.TargetID
	}
	q := s.deps.DB.Read()
	human, err := s.userScope(ctx, q, sess, req, "audit.read")
	if err != nil {
		return nil, err
	}
	// Scope restriction before any record is returned (API §15): without
	// audit.read at global scope, only this person's and their agents' events.
	sub := sess.Subject(s.deps.MachineID)
	if !s.deps.Authz.Authorize(ctx, q, sub, authorization.Request{Permission: "audit.read", Scope: authorization.Scope{Type: authorization.ScopeGlobal}}).Allowed() {
		actors := []string{human}
		insts, err := q.ListAgentInstances(ctx, s.deps.MachineID)
		if err != nil {
			return nil, err
		}
		for _, in := range insts {
			if in.UserPrincipalID == human {
				actors = append(actors, in.PrincipalID)
			}
		}
		f.ActorIDs = actors
	}
	evs, err := q.AuditEvents(ctx, f)
	if err != nil {
		return nil, err
	}
	out := &AuditResult{Events: []*storage.AuditEvent{}, LastSequence: p.AfterSequence}
	if len(evs) > limit {
		out.HasMore, evs = true, evs[:limit]
	}
	for _, e := range evs {
		out.Events = append(out.Events, e)
		out.LastSequence = e.Sequence
	}
	return out, nil
}

// ---- maintenance -----------------------------------------------------------

type healthCheckParams struct {
	VerifyBlobHashes bool `json:"verify_blob_hashes"`
}

// HealthCheckResult is the maintenance.health_check response.
type HealthCheckResult struct {
	State            string            `json:"state"`
	CheckedAt        string            `json:"checked_at"`
	Problems         []storage.Problem `json:"problems"`
	BlobsChecked     int               `json:"blobs_checked"`
	BlobsVerified    int               `json:"blobs_verified"`
	OrphanBlobCount  int               `json:"orphan_blob_files"`
	AbandonedTemp    int               `json:"abandoned_temp_files"`
	AuditFirstBadSeq int64             `json:"audit_first_bad_sequence"`
}

func (s *Server) healthCheck(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p healthCheckParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	if _, err := s.deps.Authz.Require(ctx, s.deps.DB.Read(), sess.Subject(s.deps.MachineID), authorization.Request{Permission: "maintenance.run",
		Scope: authorization.Scope{Type: authorization.ScopeGlobal}, CorrelationID: req.RequestID}); err != nil {
		return nil, err
	}
	// Read-only: this method reports and never repairs (repair is a CLI action).
	rep, err := s.deps.DB.CheckIntegrity(ctx, s.deps.Blobs, storage.CheckOptions{VerifyBlobHashes: p.VerifyBlobHashes})
	if err != nil {
		return nil, err
	}
	return &HealthCheckResult{State: rep.State, CheckedAt: rep.CheckedAt, Problems: rep.Problems, BlobsChecked: rep.BlobsChecked, BlobsVerified: rep.BlobsVerified,
		OrphanBlobCount: len(rep.OrphanBlobFiles), AbandonedTemp: rep.AbandonedTemp, AuditFirstBadSeq: rep.AuditFirstBadSeq}, nil
}
