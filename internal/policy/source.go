package policy

import (
	"context"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/evaluation"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Source supplies acknowledgment requirements from the verified, active
// policy bundle. It is the evaluation engine's only requirement source in an
// enrolled installation; a standalone installation has none.
//
// Failing safe: when an organization is enrolled but no verified bundle is
// active, the requirements are unknown, so Source returns an error instead of
// an empty list, and the caller reports the evaluation as incomplete.
type Source struct{}

// Requirements implements evaluation.RequirementSource.
func (Source) Requirements(ctx context.Context, q storage.Q, _ authorization.Subject, human string) ([]evaluation.Requirement, error) {
	st, err := q.GetPolicyState(ctx)
	if err != nil {
		return nil, err
	}
	if st.OrganizationID == nil {
		return nil, nil
	}
	pb, err := q.ActivePolicyBundle(ctx)
	if err != nil {
		return nil, err
	}
	if pb == nil {
		return nil, errs.New(errs.PolicyInvalid, "No verified organizational policy is active; requirements cannot be determined.")
	}
	b, _, err := Parse([]byte(pb.ManifestJSON))
	if err != nil {
		return nil, errs.Wrap(errs.PolicyInvalid, "The active policy bundle cannot be read.", err)
	}
	var external string
	if p, err := q.GetPrincipal(ctx, human); err != nil {
		return nil, err
	} else if p != nil && p.ExternalID != nil {
		external = *p.ExternalID
	}
	var out []evaluation.Requirement
	for _, r := range b.Policy.AckRequirements {
		if !applies(b.Scope, r.Scope, external) {
			continue
		}
		out = append(out, evaluation.Requirement{ID: r.RequirementID, Title: r.Title, ResourceID: r.ResourceID, RevisionID: r.RevisionID,
			ValidFor: time.Duration(r.ValidForSecs) * time.Second, NonOverridable: r.NonOverridable, Rescinded: r.Rescinded})
	}
	return out, nil
}

// applies decides whether a requirement addresses a person. Employee scoping
// is matched against the person's external identity. Team membership cannot
// be verified locally, so a team-scoped requirement is treated as applying:
// over-requiring is the safe failure, never silently skipping an
// acknowledgment the organization demanded.
func applies(bundle Scope, req *Scope, external string) bool {
	for _, s := range []*Scope{&bundle, req} {
		if s != nil && len(s.EmployeeIDs) > 0 && !contains(s.EmployeeIDs, external) {
			return false
		}
	}
	return true
}

// Freshness implements evaluation.FreshnessSource. A standalone installation
// has no freshness rule. An enrolled one is expired when its deadline has
// passed or cannot be read: Core never claims to be current when it cannot
// establish policy freshness (§19.3).
func (Source) Freshness(ctx context.Context, q storage.Q, now time.Time) (evaluation.Freshness, error) {
	st, err := q.GetPolicyState(ctx)
	if err != nil {
		return evaluation.Freshness{}, err
	}
	if st.OrganizationID == nil {
		return evaluation.Freshness{}, nil
	}
	pb, err := q.ActivePolicyBundle(ctx)
	if err != nil {
		return evaluation.Freshness{}, err
	}
	if pb == nil {
		return evaluation.Freshness{}, errs.New(errs.PolicyInvalid, "No verified organizational policy is active.")
	}
	b, _, err := Parse([]byte(pb.ManifestJSON))
	if err != nil {
		return evaluation.Freshness{}, errs.Wrap(errs.PolicyInvalid, "The active policy bundle cannot be read.", err)
	}
	f := evaluation.Freshness{Behavior: b.Policy.Freshness.BehaviorAfterExpiration}
	if st.FreshnessDeadline == nil {
		f.Expired = true
	} else if d, err := clock.ParseStrict(*st.FreshnessDeadline); err != nil || !now.Before(d) {
		f.Expired = true
	}
	return f, nil
}
