package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
)

// IdempotencyRetention is the minimum record lifetime (API §17: 24 hours).
const IdempotencyRetention = 24 * time.Hour

// IdempotencyRecord is a completed mutation's stored outcome.
type IdempotencyRecord struct {
	RequestHash  string
	ResponseJSON string
	CreatedAt    string
	ExpiresAt    string
}

// GetIdempotency returns the unexpired record for (principal, method, key)
// at time now, or nil.
func (q Q) GetIdempotency(ctx context.Context, principalID, method, key string, now time.Time) (*IdempotencyRecord, error) {
	var r IdempotencyRecord
	err := q.q.QueryRowContext(ctx, `SELECT request_hash, response_json, created_at, expires_at FROM idempotency_records
		WHERE principal_id = ? AND method = ? AND key = ? AND expires_at > ?`, principalID, method, key, clock.Format(now)).
		Scan(&r.RequestHash, &r.ResponseJSON, &r.CreatedAt, &r.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, classify(err, "idempotency record cannot be read")
	}
	return &r, nil
}

// PutIdempotency stores a completed outcome in the mutation's own
// transaction, replacing an expired record with the same key, and purges a
// bounded batch of expired records.
func (t *Tx) PutIdempotency(ctx context.Context, principalID, method, key, requestHash, responseJSON string) error {
	now := t.NowText()
	exp := clock.Format(t.Now().Add(IdempotencyRetention))
	if _, err := t.tx.ExecContext(ctx, `DELETE FROM idempotency_records WHERE rowid IN
		(SELECT rowid FROM idempotency_records WHERE expires_at <= ? ORDER BY expires_at LIMIT 100)`, now); err != nil {
		return classify(err, "idempotency records cannot be purged")
	}
	_, err := t.tx.ExecContext(ctx, `INSERT INTO idempotency_records(principal_id, method, key, request_hash, status, response_json, created_at, expires_at)
		VALUES (?,?,?,?, 'completed', ?,?,?)`, principalID, method, key, requestHash, responseJSON, now, exp)
	return classify(err, "idempotency record cannot be stored")
}
