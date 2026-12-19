package resources

import (
	"context"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// QuotaSource supplies the organization's storage cap (R-28): the maximum
// managed bytes local content may use, or 0 for none. policy.Source
// implements it from the verified bundle.
type QuotaSource interface {
	StorageLimit(ctx context.Context, q storage.Q) (int64, error)
}

// WithQuota makes the service enforce an organization storage cap.
func (s *Service) WithQuota(q QuotaSource) *Service {
	s.quota = q
	return s
}

// checkQuota rejects a write that would take local storage past the cap. It
// applies to local content written by people and agents; organization content
// and the system principal's own installs are exempt, so a quota can never
// break a mandate. Revisions are immutable, so a revision always adds bytes.
func (s *Service) checkQuota(ctx context.Context, tx *storage.Tx, c Caller, res *storage.Resource, incoming int64) error {
	if s.quota == nil || res.OrganizationID != nil {
		return nil
	}
	if p, err := tx.GetPrincipal(ctx, c.Subject.PrincipalID); err != nil {
		return err
	} else if p != nil && p.Type == "system" {
		return nil
	}
	limit, err := s.quota.StorageLimit(ctx, tx.Q)
	if err != nil || limit <= 0 {
		return err
	}
	used, err := tx.LocalStorageBytes(ctx)
	if err != nil {
		return err
	}
	if used+incoming > limit {
		return errs.New(errs.StorageQuotaExceeded, "this change would exceed the storage limit set by your organization").
			WithDetails(map[string]any{"limit_bytes": limit, "used_bytes": used, "required_bytes": incoming})
	}
	return nil
}
