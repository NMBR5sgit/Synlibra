package storage

import (
	"context"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

// Change mirrors change_log.
type Change struct {
	Sequence      int64   `json:"sequence"`
	EntityType    string  `json:"entity_type"`
	EntityID      string  `json:"entity_id"`
	ChangeType    string  `json:"change_type"`
	ChangedAt     string  `json:"changed_at"`
	Generation    int64   `json:"generation"`
	CorrelationID *string `json:"correlation_id"`
}

// AppendChange records an invalidation entry in the current transaction.
func (t *Tx) AppendChange(ctx context.Context, entityType, entityID, changeType string, generation int64, correlationID *string) (int64, error) {
	res, err := t.tx.ExecContext(ctx, `INSERT INTO change_log(entity_type, entity_id, change_type, changed_at, generation, correlation_id)
		VALUES (?,?,?,?,?,?)`, entityType, entityID, changeType, t.NowText(), generation, correlationID)
	if err != nil {
		return 0, classify(err, "change record cannot be written")
	}
	return res.LastInsertId()
}

// LatestChangeSequence returns the highest committed change sequence.
func (q Q) LatestChangeSequence(ctx context.Context) (int64, error) {
	var s int64
	err := q.q.QueryRowContext(ctx, "SELECT ifnull(max(sequence),0) FROM change_log").Scan(&s)
	return s, classify(err, "change sequence cannot be read")
}

// OldestChangeSequence returns the lowest retained change sequence (0 if none).
func (q Q) OldestChangeSequence(ctx context.Context) (int64, error) {
	var s int64
	err := q.q.QueryRowContext(ctx, "SELECT ifnull(min(sequence),0) FROM change_log").Scan(&s)
	return s, classify(err, "change sequence cannot be read")
}

// ChangesSince returns up to limit changes after seq, plus hasMore.
func (q Q) ChangesSince(ctx context.Context, after int64, limit int) ([]Change, bool, error) {
	if limit <= 0 || limit > 1000 {
		return nil, false, errs.New(errs.APIInvalidRequest, "maximum_results must be between 1 and 1000")
	}
	rows, err := q.q.QueryContext(ctx, `SELECT sequence, entity_type, entity_id, change_type, changed_at, generation, correlation_id
		FROM change_log WHERE sequence > ? ORDER BY sequence LIMIT ?`, after, limit+1)
	if err != nil {
		return nil, false, classify(err, "changes cannot be read")
	}
	defer rows.Close()
	out := []Change{}
	for rows.Next() {
		var c Change
		if err := rows.Scan(&c.Sequence, &c.EntityType, &c.EntityID, &c.ChangeType, &c.ChangedAt, &c.Generation, &c.CorrelationID); err != nil {
			return nil, false, classify(err, "changes cannot be read")
		}
		out = append(out, c)
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, rows.Err()
}
