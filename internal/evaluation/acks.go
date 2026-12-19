package evaluation

import (
	"context"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Requirement is an acknowledgment requirement that applies to the caller.
// Requirements come only from verified organizational policy (Phase 10); a
// standalone installation has none (MATCH §12, R-12).
type Requirement struct {
	ID         string
	Title      string
	ResourceID *string
	// RevisionID binds the requirement to one revision: acknowledgments of
	// other revisions do not satisfy it.
	RevisionID *string
	// ValidFor bounds how long a verified acknowledgment satisfies the
	// requirement (0 = no expiry).
	ValidFor       time.Duration
	NonOverridable bool
	Rescinded      bool
	// ExceptionApplies is an authorized exception for this person.
	ExceptionApplies bool
}

// BehaviorDisableOrg is the signed freshness behavior under which organization
// rules stop applying once the policy expires (R-27). It equals
// policy.AfterDisableOrg; the policy package imports evaluation, so the value
// is repeated here and pinned by a test.
const BehaviorDisableOrg = "disable_organization_rules"

// LockdownSource is implemented by sources backed by signed organizational
// policy. It returns the rule text while the organization's kill switch is
// engaged, or "" (R-27 item 3).
type LockdownSource interface {
	Lockdown(ctx context.Context, q storage.Q) (string, error)
}

// Freshness is the offline status of the active organizational policy.
type Freshness struct {
	// Expired is true when the freshness deadline has passed.
	Expired bool
	// Behavior is the policy-defined behavior after expiration.
	Behavior string
}

// FreshnessSource is implemented by requirement sources backed by signed
// organizational policy. A source without it has no freshness rule.
type FreshnessSource interface {
	Freshness(ctx context.Context, q storage.Q, now time.Time) (Freshness, error)
}

// RequirementSource lists the requirements applicable to a human principal.
type RequirementSource interface {
	Requirements(ctx context.Context, q storage.Q, sub authorization.Subject, human string) ([]Requirement, error)
}

// Requirement states (MATCH §12.3).
const (
	AckRequired       = "required"
	AckUnverified     = "acknowledged_unverified"
	AckVerified       = "verified"
	AckExpired        = "expired"
	AckRescinded      = "rescinded"
	AckException      = "exception_applies"
	AckRejected       = "acknowledgment_rejected"
	AckRevisionChange = "revision_changed"
)

// RequirementState is a requirement with its evaluated state. A state is
// blocking unless it is verified, rescinded or covered by an exception.
type RequirementState struct {
	RequirementID  string  `json:"requirement_id"`
	Title          string  `json:"title"`
	ResourceID     *string `json:"resource_id"`
	RevisionID     *string `json:"revision_id"`
	State          string  `json:"state"`
	Blocking       bool    `json:"blocking"`
	NonOverridable bool    `json:"non_overridable"`
	AcknowledgedAt *string `json:"acknowledged_at"`
	ExpiresAt      *string `json:"expires_at"`
}

// EvaluateAcknowledgment derives a requirement's state from the human's
// append-only acknowledgments (newest first). Only verified acknowledgments by
// the human principal count; an agent cannot acknowledge for a person (MATCH
// §12.2): acknowledgments are looked up by the human's principal ID only.
func EvaluateAcknowledgment(r Requirement, acks []storage.Acknowledgment, now time.Time) RequirementState {
	st := RequirementState{RequirementID: r.ID, Title: r.Title, ResourceID: r.ResourceID, RevisionID: r.RevisionID,
		State: AckRequired, Blocking: true, NonOverridable: r.NonOverridable}
	switch {
	case r.Rescinded:
		st.State, st.Blocking = AckRescinded, false
		return st
	case r.ExceptionApplies && !r.NonOverridable:
		// A non-overridable requirement admits no exception (MATCH §12.4).
		st.State, st.Blocking = AckException, false
		return st
	}
	sawUnverified, sawRejected, sawOtherRevision := false, false, false
	for _, a := range acks {
		if r.RevisionID != nil && (a.RevisionID == nil || *a.RevisionID != *r.RevisionID) {
			sawOtherRevision = true
			continue
		}
		switch a.VerificationStatus {
		case "unverified":
			sawUnverified = true
			continue
		case "rejected":
			sawRejected = true
			continue
		case "verified":
		default:
			continue
		}
		at, err := clock.ParseStrict(a.AcknowledgedAt)
		if err != nil || at.After(now) {
			continue // an unreadable or future time never satisfies anything
		}
		ack := a.AcknowledgedAt
		st.AcknowledgedAt = &ack
		if r.ValidFor > 0 {
			exp := clock.Format(at.Add(r.ValidFor))
			st.ExpiresAt = &exp
			if !now.Before(at.Add(r.ValidFor)) {
				st.State = AckExpired
				return st
			}
		}
		st.State, st.Blocking = AckVerified, false
		return st
	}
	switch {
	case sawUnverified:
		st.State = AckUnverified
	case sawRejected:
		st.State = AckRejected
	case sawOtherRevision:
		st.State = AckRevisionChange
	}
	return st
}
