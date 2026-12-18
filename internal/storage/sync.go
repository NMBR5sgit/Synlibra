package storage

import (
	"context"
	"database/sql"
	"errors"
)

// SyncState mirrors the sync_state singleton.
type SyncState struct {
	SyncURL             *string
	SubscriptionState   string
	AuditAckedSequence  int64
	LastSyncAt          *string
	LastErrorCode       *string
	ConsecutiveFailures int64
	NextAttemptAt       *string
}

// GetSyncState reads the synchronization state.
func (q Q) GetSyncState(ctx context.Context) (*SyncState, error) {
	var s SyncState
	err := q.q.QueryRowContext(ctx, `SELECT sync_url, subscription_state, audit_acked_sequence, last_sync_at, last_error_code,
		consecutive_failures, next_attempt_at FROM sync_state WHERE singleton_id = 1`).
		Scan(&s.SyncURL, &s.SubscriptionState, &s.AuditAckedSequence, &s.LastSyncAt, &s.LastErrorCode, &s.ConsecutiveFailures, &s.NextAttemptAt)
	if errors.Is(err, sql.ErrNoRows) {
		return &SyncState{SubscriptionState: "active"}, nil
	}
	if err != nil {
		return nil, classify(err, "sync state cannot be read")
	}
	return &s, nil
}

// PutSyncState replaces the synchronization state. The audit acknowledgment
// can never move backward (trigger).
func (t *Tx) PutSyncState(ctx context.Context, s *SyncState) error {
	_, err := t.tx.ExecContext(ctx, `UPDATE sync_state SET sync_url = ?, subscription_state = ?, audit_acked_sequence = ?, last_sync_at = ?,
		last_error_code = ?, consecutive_failures = ?, next_attempt_at = ? WHERE singleton_id = 1`,
		s.SyncURL, s.SubscriptionState, s.AuditAckedSequence, s.LastSyncAt, s.LastErrorCode, s.ConsecutiveFailures, s.NextAttemptAt)
	return classify(err, "sync state cannot be updated")
}
