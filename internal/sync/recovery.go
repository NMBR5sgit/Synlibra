package sync

import (
	"context"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
)

// BuildRecoveryReport gathers the machine's recovery state from local state
// only (R-26). It is sent after health in each sync cycle and on every
// recovery event.
func (s *Syncer) BuildRecoveryReport(ctx context.Context) RecoveryReport {
	now := s.DB.Clock().Now()
	r := RecoveryReport{MachineID: s.MachineID, ReportedAt: clock.Format(now),
		CoreVersion: s.CoreVersion, Reasons: []string{}}
	q := s.DB.Read()
	ps, perr := q.GetPolicyState(ctx)
	st, serr := q.GetSyncState(ctx)
	last, aerr := q.LastAuditSequence(ctx)
	if perr != nil || serr != nil || aerr != nil {
		r.State, r.Reasons = RecoveryUnhealthy, []string{"database_unreadable"}
		return r
	}
	r.PolicySequence, r.LastVerifiedAt = ps.ActiveSequence, ps.LastVerifiedAt
	r.AuditQueueDepth = max(last-st.AuditAckedSequence, 0)
	r.SyncFailures, r.LastErrorCode, r.LastRemoteCode = st.ConsecutiveFailures, st.LastErrorCode, st.LastRemoteCode
	r.State = RecoveryHealthy
	r.ResyncRequired = false
	if ps.ActiveSequence == 0 {
		r.State = RecoveryDegraded
		r.Reasons = append(r.Reasons, "no_policy_active")
	}
	if st.ConsecutiveFailures > 0 {
		r.State = RecoveryDegraded
		r.Reasons = append(r.Reasons, "sync_failing")
	}
	if st.LastRemoteCode != nil && *st.LastRemoteCode != "" {
		r.Reasons = append(r.Reasons, "remote:"+*st.LastRemoteCode)
	}
	return r
}
