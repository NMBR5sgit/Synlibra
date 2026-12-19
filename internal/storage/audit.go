package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
)

// GenesisHash is the prev_hash of the first audit event.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditEvent mirrors audit_events.
type AuditEvent struct {
	ID               string         `json:"id"`
	Sequence         int64          `json:"event_sequence"`
	OccurredAt       string         `json:"occurred_at"`
	RecordedAt       string         `json:"recorded_at"`
	ActorPrincipalID *string        `json:"actor_principal_id"`
	MachineID        *string        `json:"machine_id"`
	AgentInstanceID  *string        `json:"agent_instance_id"`
	EventType        string         `json:"event_type"`
	TargetType       *string        `json:"target_type"`
	TargetID         *string        `json:"target_id"`
	Result           string         `json:"result"`
	ReasonCode       *string        `json:"reason_code"`
	CorrelationID    *string        `json:"correlation_id"`
	PolicySequence   *int64         `json:"policy_sequence"`
	Details          map[string]any `json:"details"`
	PrevHash         string         `json:"prev_hash"`
	EventHash        string         `json:"event_hash"`
}

// forbiddenDetailKeys must never appear in audit details (AUTHZ §14.3).
var forbiddenDetailKeys = []string{"password", "api_key", "private_key", "prompt", "conversation", "secret", "token", "content"}

func checkDetails(d map[string]any) error {
	for k, v := range d {
		lk := strings.ToLower(k)
		for _, f := range forbiddenDetailKeys {
			if lk == f || strings.HasSuffix(lk, "_"+f) {
				return errs.Newf(errs.SystemInternal, "audit details may not contain %q", k)
			}
		}
		if m, ok := v.(map[string]any); ok {
			if err := checkDetails(m); err != nil {
				return err
			}
		}
	}
	return nil
}

// hashEvent computes the chain hash over the canonical event (excluding event_hash).
func hashEvent(e *AuditEvent) (string, error) {
	c := *e
	c.EventHash = ""
	b, err := canonjson.Marshal(c)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(e.PrevHash))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// AppendAudit appends an event in the current transaction. It fills ID,
// sequence, timestamps and chain hashes. Failure aborts the caller's transaction.
func (t *Tx) AppendAudit(ctx context.Context, e *AuditEvent) error {
	if e.Details == nil {
		e.Details = map[string]any{}
	}
	if err := checkDetails(e.Details); err != nil {
		return err
	}
	// Bounded free-text fields: callers pass request-derived values (request
	// IDs as correlation IDs), so the audit record cannot be bloated by them.
	for _, f := range []struct {
		v   *string
		max int
	}{{e.CorrelationID, 128}, {e.ReasonCode, 128}, {e.TargetType, 64}, {e.TargetID, 256}} {
		if f.v != nil && len(*f.v) > f.max {
			return errs.New(errs.SystemInternal, "audit event field exceeds its maximum length")
		}
	}
	var lastSeq sql.NullInt64
	var lastHash sql.NullString
	err := t.tx.QueryRowContext(ctx, "SELECT event_sequence, event_hash FROM audit_events ORDER BY event_sequence DESC LIMIT 1").Scan(&lastSeq, &lastHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return classify(err, "audit sequence cannot be read")
	}
	e.ID = ids.NewAt(t.now)
	e.Sequence = lastSeq.Int64 + 1
	e.PrevHash = GenesisHash
	if lastHash.Valid {
		e.PrevHash = lastHash.String
	}
	if e.OccurredAt == "" {
		e.OccurredAt = t.NowText()
	}
	e.RecordedAt = t.NowText()
	// Round-trip details through JSON so the hash covers exactly the stored form.
	dj, err := json.Marshal(e.Details)
	if err != nil {
		return errs.Wrap(errs.SystemInternal, "", err)
	}
	var norm map[string]any
	dec := json.NewDecoder(strings.NewReader(string(dj)))
	dec.UseNumber()
	if err := dec.Decode(&norm); err != nil {
		return errs.Wrap(errs.SystemInternal, "", err)
	}
	e.Details = norm
	if e.EventHash, err = hashEvent(e); err != nil {
		return errs.Wrap(errs.SystemInternal, "", err)
	}
	_, err = t.tx.ExecContext(ctx, `INSERT INTO audit_events(id, event_sequence, occurred_at, recorded_at, actor_principal_id, machine_id, agent_instance_id,
		event_type, target_type, target_id, result, reason_code, correlation_id, policy_sequence, details_json, prev_hash, event_hash)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.Sequence, e.OccurredAt, e.RecordedAt, e.ActorPrincipalID, e.MachineID, e.AgentInstanceID,
		e.EventType, e.TargetType, e.TargetID, e.Result, e.ReasonCode, e.CorrelationID, e.PolicySequence, string(dj), e.PrevHash, e.EventHash)
	return classify(err, "audit event cannot be recorded")
}

// AuditFilter selects audit events.
type AuditFilter struct {
	AfterSequence int64
	Limit         int
	EventTypes    []string
	TargetID      *string
	// ActorIDs restricts results to these actors (scope restriction); nil = all.
	ActorIDs []string
}

const auditCols = `id, event_sequence, occurred_at, recorded_at, actor_principal_id, machine_id, agent_instance_id, event_type,
	target_type, target_id, result, reason_code, correlation_id, policy_sequence, details_json, prev_hash, event_hash`

func scanAudit(rows *sql.Rows) (*AuditEvent, error) {
	var e AuditEvent
	var dj string
	if err := rows.Scan(&e.ID, &e.Sequence, &e.OccurredAt, &e.RecordedAt, &e.ActorPrincipalID, &e.MachineID, &e.AgentInstanceID,
		&e.EventType, &e.TargetType, &e.TargetID, &e.Result, &e.ReasonCode, &e.CorrelationID, &e.PolicySequence, &dj, &e.PrevHash, &e.EventHash); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(dj))
	dec.UseNumber()
	if err := dec.Decode(&e.Details); err != nil {
		return nil, err
	}
	return &e, nil
}

// AuditEvents returns events after a sequence, ordered, bounded.
func (q Q) AuditEvents(ctx context.Context, f AuditFilter) ([]*AuditEvent, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	sb := strings.Builder{}
	sb.WriteString("SELECT " + auditCols + " FROM audit_events WHERE event_sequence > ?")
	args := []any{f.AfterSequence}
	if len(f.EventTypes) > 0 {
		sb.WriteString(" AND event_type IN (" + placeholders(len(f.EventTypes)) + ")")
		for _, s := range f.EventTypes {
			args = append(args, s)
		}
	}
	if f.TargetID != nil {
		sb.WriteString(" AND target_id = ?")
		args = append(args, *f.TargetID)
	}
	if f.ActorIDs != nil {
		if len(f.ActorIDs) == 0 {
			return nil, nil
		}
		sb.WriteString(" AND actor_principal_id IN (" + placeholders(len(f.ActorIDs)) + ")")
		for _, s := range f.ActorIDs {
			args = append(args, s)
		}
	}
	sb.WriteString(" ORDER BY event_sequence LIMIT ?")
	args = append(args, f.Limit)
	rows, err := q.q.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, classify(err, "audit events cannot be read")
	}
	defer rows.Close()
	var out []*AuditEvent
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, classify(err, "audit events cannot be read")
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyAuditChain recomputes the hash chain; returns the first broken sequence or 0.
func (q Q) VerifyAuditChain(ctx context.Context) (int64, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+auditCols+" FROM audit_events ORDER BY event_sequence")
	if err != nil {
		return 0, classify(err, "audit events cannot be read")
	}
	defer rows.Close()
	prev := GenesisHash
	var expectSeq int64 = 1
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return 0, classify(err, "audit events cannot be read")
		}
		if e.Sequence != expectSeq || e.PrevHash != prev {
			return e.Sequence, nil
		}
		h, err := hashEvent(e)
		if err != nil || h != e.EventHash {
			return e.Sequence, nil
		}
		prev = e.EventHash
		expectSeq++
	}
	return 0, rows.Err()
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.Repeat("?,", n-1) + "?"
}

// LastAuditSequence returns the highest audit event sequence (0 when empty).
func (q Q) LastAuditSequence(ctx context.Context) (int64, error) {
	var n int64
	err := q.q.QueryRowContext(ctx, "SELECT ifnull(max(event_sequence), 0) FROM audit_events").Scan(&n)
	if err != nil {
		return 0, classify(err, "audit position cannot be read")
	}
	return n, nil
}
