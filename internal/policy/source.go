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

// Core wires Source as its only requirement source; it must carry every
// organizational policy capability the evaluation engine looks for.
var (
	_ evaluation.RequirementSource = Source{}
	_ evaluation.FreshnessSource   = Source{}
	_ evaluation.OrgPolicySource   = Source{}
	_ evaluation.LockdownSource    = Source{}
	_ authorization.Restrictions   = Source{}
)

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

// OrgPolicy implements evaluation.OrgPolicySource: the mandates and
// restrictions of the active bundle that address this person, plus the
// payload digests the organization declared. Standalone has none; an
// enrolled installation without a verified bundle is undeterminable.
func (Source) OrgPolicy(ctx context.Context, q storage.Q, human string) (*evaluation.OrgPolicy, error) {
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
		return nil, errs.New(errs.PolicyInvalid, "No verified organizational policy is active.")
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
	out := &evaluation.OrgPolicy{PayloadHashes: map[string]string{}}
	for _, m := range b.Policy.MandatoryResources {
		if applies(b.Scope, m.Scope, external) {
			out.Mandates = append(out.Mandates, evaluation.Mandate{ResourceID: m.ResourceID, RevisionID: m.RevisionID})
		}
	}
	for _, r := range b.Policy.ResourceRestrictions {
		if applies(b.Scope, r.Scope, external) {
			out.Restrictions = append(out.Restrictions, evaluation.Restriction{ID: r.RestrictionID, ResourceIDs: r.ResourceIDs,
				ResourceTypes: r.ResourceTypes, Authorities: r.Authorities})
		}
	}
	for _, p := range b.ResourcePayloads {
		out.PayloadHashes[p.ResourceID] = p.SHA256
	}
	return out, nil
}

// activeLockdown returns the kill-switch rule text of the active bundle, or
// "". A standalone installation, or one with no readable bundle, has none:
// an unreadable policy is reported by the requirement stage instead.
func activeLockdown(ctx context.Context, q storage.Q) (string, error) {
	st, err := q.GetPolicyState(ctx)
	if err != nil || st.OrganizationID == nil {
		return "", err
	}
	pb, err := q.ActivePolicyBundle(ctx)
	if err != nil || pb == nil {
		return "", err
	}
	b, _, err := Parse([]byte(pb.ManifestJSON))
	if err != nil || b.Policy.Lockdown == nil || !b.Policy.Lockdown.Active {
		return "", nil
	}
	if t := b.Policy.Lockdown.RuleText; t != "" {
		return t, nil
	}
	return DefaultLockdownText, nil
}

// Lockdown implements evaluation.LockdownSource.
func (Source) Lockdown(ctx context.Context, q storage.Q) (string, error) {
	return activeLockdown(ctx, q)
}

// lockedPermissions are the operations frozen while the kill switch is
// engaged: every write to local resources (R-27 item 3). Reads, exports,
// acknowledgments and the system principal's policy sync stay available, so
// the organization can lift the lockdown with a later bundle.
var lockedPermissions = map[string]bool{
	"resource.create": true, "resource.import": true, "resource.revise": true, "resource.activate": true,
	"resource.deactivate": true, "resource.archive": true, "resource.delete": true, "resource.restore": true,
	"resource.quarantine": true, "resource.release_quarantine": true, "resource.change_trust": true,
	"resource.manage_permissions": true, "dependency.manage": true, "collection.manage": true,
}

// Evaluate implements authorization.Restrictions: it blocks the frozen
// permissions while the kill switch is engaged.
func (Source) Evaluate(ctx context.Context, q storage.Q, _ *authorization.Context, p *authorization.Permission, _ *storage.Resource, _ authorization.Scope) (authorization.Outcome, string, error) {
	if !lockedPermissions[p.Name] {
		return "", "", nil
	}
	text, err := activeLockdown(ctx, q)
	if err != nil || text == "" {
		return "", "", err
	}
	return authorization.PolicyBlocked, "organization_lockdown", nil
}

// StorageLimit returns the strictest storage cap of the active bundle, or 0
// for none (R-28). It follows the same expiry rule as the other organization
// rules: once freshness has expired under disable_organization_rules, the cap
// no longer applies.
func (s Source) StorageLimit(ctx context.Context, q storage.Q) (int64, error) {
	st, err := q.GetPolicyState(ctx)
	if err != nil || st.OrganizationID == nil {
		return 0, err
	}
	pb, err := q.ActivePolicyBundle(ctx)
	if err != nil || pb == nil {
		return 0, err
	}
	b, _, err := Parse([]byte(pb.ManifestJSON))
	if err != nil {
		return 0, nil
	}
	var limit int64
	for _, r := range b.Policy.StorageRestrictions {
		if limit == 0 || r.MaxTotalBytes < limit {
			limit = r.MaxTotalBytes
		}
	}
	if limit == 0 {
		return 0, nil
	}
	if f, err := s.Freshness(ctx, q, clock.System{}.Now()); err == nil && f.Expired && f.Behavior == AfterDisableOrg {
		return 0, nil
	}
	return limit, nil
}
