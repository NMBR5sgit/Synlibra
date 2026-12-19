package sync

import (
	"context"
	"runtime"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
)

// A queue deeper than this many unacknowledged events is a degraded sign.
var AuditQueueDegraded int64 = 1000

// BuildHealth gathers the machine's health from local state only. A failure
// to read the database makes the machine unhealthy rather than failing the
// report.
func (s *Syncer) BuildHealth(ctx context.Context) HealthReport {
	now := s.DB.Clock().Now()
	h := HealthReport{MachineID: s.MachineID, ReportedAt: clock.Format(now), CoreVersion: s.CoreVersion,
		OS: runtime.GOOS, Arch: runtime.GOARCH, Reasons: []string{}, DatabaseOK: true}
	q := s.DB.Read()
	ps, perr := q.GetPolicyState(ctx)
	st, serr := q.GetSyncState(ctx)
	last, aerr := q.LastAuditSequence(ctx)
	if perr != nil || serr != nil || aerr != nil {
		h.DatabaseOK, h.Status = false, HealthUnhealthy
		h.Reasons = append(h.Reasons, "database_unreadable")
		return h
	}
	h.PolicySequence, h.PolicyGeneration, h.LastVerifiedAt = ps.ActiveSequence, ps.PolicyGeneration, ps.LastVerifiedAt
	h.PolicyFresh = ps.ActiveSequence > 0
	if ps.FreshnessDeadline != nil {
		if d, err := clock.ParseStrict(*ps.FreshnessDeadline); err != nil || !now.Before(d) {
			h.PolicyFresh = false
		}
	} else if ps.ActiveSequence > 0 {
		h.PolicyFresh = false
	}
	h.AuditQueueDepth = max(last-st.AuditAckedSequence, 0)
	h.SyncFailures, h.LastSyncAt, h.LastErrorCode, h.LastRemoteCode = st.ConsecutiveFailures, st.LastSyncAt, st.LastErrorCode, st.LastRemoteCode
	h.Status = HealthHealthy
	degrade := func(reason string) {
		h.Status = HealthDegraded
		h.Reasons = append(h.Reasons, reason)
	}
	switch {
	case ps.ActiveSequence == 0:
		degrade("no_policy_active")
	case !h.PolicyFresh:
		degrade("policy_stale")
	}
	if h.SyncFailures > 0 {
		degrade("sync_failing")
	}
	if h.AuditQueueDepth > AuditQueueDegraded {
		degrade("audit_queue_deep")
	}
	return h
}
