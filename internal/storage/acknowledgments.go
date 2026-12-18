package storage

import (
	"context"
	"encoding/json"
)

// Acknowledgment mirrors an append-only acknowledgments row (DB §4.10).
type Acknowledgment struct {
	ID                 string
	RequirementID      string
	ResourceID         *string
	RevisionID         *string
	PrincipalID        string
	AgentInstanceID    *string
	EventKind          string
	AcknowledgedAt     string
	EvidenceType       string
	Evidence           map[string]any
	VerificationStatus string
	CreatedAt          string
}

const ackCols = `id, requirement_id, resource_id, revision_id, principal_id, agent_instance_id, event_kind, acknowledged_at,
	evidence_type, evidence_json, verification_status, created_at`

// InsertAcknowledgment appends an acknowledgment. Rows are immutable (the
// schema rejects updates and deletes).
func (t *Tx) InsertAcknowledgment(ctx context.Context, a *Acknowledgment) error {
	if a.EventKind == "" {
		a.EventKind = "employee_acknowledgment"
	}
	if a.Evidence == nil {
		a.Evidence = map[string]any{}
	}
	ev, err := json.Marshal(a.Evidence)
	if err != nil {
		return classify(err, "acknowledgment evidence cannot be encoded")
	}
	a.CreatedAt = t.NowText()
	_, err = t.tx.ExecContext(ctx, "INSERT INTO acknowledgments("+ackCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
		a.ID, a.RequirementID, a.ResourceID, a.RevisionID, a.PrincipalID, a.AgentInstanceID, a.EventKind, a.AcknowledgedAt,
		a.EvidenceType, string(ev), a.VerificationStatus, a.CreatedAt)
	return classify(err, "acknowledgment cannot be stored")
}

// AcknowledgmentsOf returns a principal's acknowledgments of a requirement,
// newest first.
func (q Q) AcknowledgmentsOf(ctx context.Context, principalID, requirementID string) ([]Acknowledgment, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+ackCols+` FROM acknowledgments WHERE principal_id = ? AND requirement_id = ?
		ORDER BY acknowledged_at DESC, id DESC`, principalID, requirementID)
	if err != nil {
		return nil, classify(err, "acknowledgments cannot be read")
	}
	defer rows.Close()
	var out []Acknowledgment
	for rows.Next() {
		var a Acknowledgment
		var ev string
		if err := rows.Scan(&a.ID, &a.RequirementID, &a.ResourceID, &a.RevisionID, &a.PrincipalID, &a.AgentInstanceID, &a.EventKind,
			&a.AcknowledgedAt, &a.EvidenceType, &ev, &a.VerificationStatus, &a.CreatedAt); err != nil {
			return nil, classify(err, "acknowledgments cannot be read")
		}
		_ = json.Unmarshal([]byte(ev), &a.Evidence)
		out = append(out, a)
	}
	return out, classify(rows.Err(), "acknowledgments cannot be read")
}
