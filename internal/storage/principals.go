package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

// Principal mirrors the principals table.
type Principal struct {
	ID          string
	Type        string
	IDNamespace *string
	ExternalID  *string
	DisplayName string
	Source      string
	Status      string
	CreatedAt   string
	UpdatedAt   string
}

const principalCols = "id, principal_type, id_namespace, external_id, display_name, source, status, created_at, updated_at"

func scanPrincipal(row interface{ Scan(...any) error }) (*Principal, error) {
	var p Principal
	if err := row.Scan(&p.ID, &p.Type, &p.IDNamespace, &p.ExternalID, &p.DisplayName, &p.Source, &p.Status, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	return &p, nil
}

// InsertPrincipal inserts p (ID and timestamps must be set by caller or are filled).
func (t *Tx) InsertPrincipal(ctx context.Context, p *Principal) error {
	if p.CreatedAt == "" {
		p.CreatedAt = t.NowText()
	}
	p.UpdatedAt = p.CreatedAt
	if p.Source == "" {
		p.Source = "local"
	}
	_, err := t.tx.ExecContext(ctx, "INSERT INTO principals("+principalCols+") VALUES (?,?,?,?,?,?,?,?,?)",
		p.ID, p.Type, p.IDNamespace, p.ExternalID, p.DisplayName, p.Source, p.Status, p.CreatedAt, p.UpdatedAt)
	return classify(err, "principal cannot be stored")
}

// GetPrincipal returns a principal or CORE.RESOURCE.NOT_FOUND-style nil,nil.
func (q Q) GetPrincipal(ctx context.Context, id string) (*Principal, error) {
	p, err := scanPrincipal(q.q.QueryRowContext(ctx, "SELECT "+principalCols+" FROM principals WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, classify(err, "principal cannot be read")
}

// FindPrincipalByExternal looks up a principal by OS/external identity.
func (q Q) FindPrincipalByExternal(ctx context.Context, ns, ext string) (*Principal, error) {
	p, err := scanPrincipal(q.q.QueryRowContext(ctx, "SELECT "+principalCols+" FROM principals WHERE id_namespace = ? AND external_id = ?", ns, ext))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, classify(err, "principal cannot be read")
}

// SetPrincipalStatus changes a principal's status.
func (t *Tx) SetPrincipalStatus(ctx context.Context, id, status string) error {
	res, err := t.tx.ExecContext(ctx, "UPDATE principals SET status = ?, updated_at = ? WHERE id = ?", status, t.NowText(), id)
	if err != nil {
		return classify(err, "principal cannot be updated")
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errs.New(errs.ResourceNotFound, "principal not found")
	}
	return nil
}

// AddMembership adds member to group (DB triggers enforce group type and acyclicity).
func (t *Tx) AddMembership(ctx context.Context, groupID, memberID, by string) error {
	_, err := t.tx.ExecContext(ctx, "INSERT INTO principal_memberships(group_id, member_id, created_at, created_by) VALUES (?,?,?,?)",
		groupID, memberID, t.NowText(), by)
	return classify(err, "membership cannot be stored")
}

// RemoveMembership removes a membership row.
func (t *Tx) RemoveMembership(ctx context.Context, groupID, memberID string) (bool, error) {
	res, err := t.tx.ExecContext(ctx, "DELETE FROM principal_memberships WHERE group_id = ? AND member_id = ?", groupID, memberID)
	if err != nil {
		return false, classify(err, "membership cannot be removed")
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// GroupsOf returns all active groups transitively containing member. The walk
// passes only through active groups: a disabled group (for example a disabled
// sub-department) cuts the chain, so its members do not inherit its parents.
func (q Q) GroupsOf(ctx context.Context, memberID string) ([]string, error) {
	rows, err := q.q.QueryContext(ctx, `WITH RECURSIVE g(id) AS (
		SELECT pm.group_id FROM principal_memberships pm
			JOIN principals p ON p.id = pm.group_id AND p.status = 'active'
			WHERE pm.member_id = ?
		UNION SELECT pm.group_id FROM principal_memberships pm
			JOIN g ON pm.member_id = g.id
			JOIN principals p ON p.id = pm.group_id AND p.status = 'active')
		SELECT id FROM g ORDER BY id`, memberID)
	if err != nil {
		return nil, classify(err, "memberships cannot be read")
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, classify(err, "memberships cannot be read")
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Machine mirrors the machines table.
type Machine struct {
	ID                 string
	Fingerprint        string
	Status             string
	OrganizationID     *string
	EnrollmentID       *string
	LastPolicySequence int64
	LastVerifiedAt     *string
}

// InsertMachine inserts the local machine record.
func (t *Tx) InsertMachine(ctx context.Context, m *Machine) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO machines(id, machine_fingerprint, status, organization_id, enrollment_id, created_at, updated_at, last_policy_sequence, last_verified_at)
		VALUES (?,?,?,?,?,?,?,?,?)`, m.ID, m.Fingerprint, m.Status, m.OrganizationID, m.EnrollmentID, t.NowText(), t.NowText(), m.LastPolicySequence, m.LastVerifiedAt)
	return classify(err, "machine cannot be stored")
}

// GetMachine reads a machine.
func (q Q) GetMachine(ctx context.Context, id string) (*Machine, error) {
	var m Machine
	err := q.q.QueryRowContext(ctx, `SELECT id, machine_fingerprint, status, organization_id, enrollment_id, last_policy_sequence, last_verified_at FROM machines WHERE id = ?`, id).
		Scan(&m.ID, &m.Fingerprint, &m.Status, &m.OrganizationID, &m.EnrollmentID, &m.LastPolicySequence, &m.LastVerifiedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &m, classify(err, "machine cannot be read")
}

// UpdateMachineEnrollment sets enrollment fields and status.
func (t *Tx) UpdateMachineEnrollment(ctx context.Context, id, status string, orgID, enrollmentID *string) error {
	_, err := t.tx.ExecContext(ctx, "UPDATE machines SET status = ?, organization_id = ?, enrollment_id = ?, updated_at = ? WHERE id = ?",
		status, orgID, enrollmentID, t.NowText(), id)
	return classify(err, "machine cannot be updated")
}

// UpdateMachinePolicy records the last verified policy sequence.
func (t *Tx) UpdateMachinePolicy(ctx context.Context, id string, seq int64, verifiedAt string) error {
	_, err := t.tx.ExecContext(ctx, "UPDATE machines SET last_policy_sequence = ?, last_verified_at = ?, updated_at = ? WHERE id = ?",
		seq, verifiedAt, t.NowText(), id)
	return classify(err, "machine cannot be updated")
}

// AgentInstance mirrors agent_instances.
type AgentInstance struct {
	ID              string
	PrincipalID     string
	UserPrincipalID string
	MachineID       string
	AgentType       string
	AgentName       string
	AdapterVersion  string
	CoreAPIVersion  string
	CapabilityLevel int
	Status          string
	RegisteredAt    string
	LastSeenAt      *string
	Capabilities    []string
	HostProfile     map[string]any
}

const agentCols = "id, principal_id, user_principal_id, machine_id, agent_type, agent_name, adapter_version, core_api_version, capability_level, status, registered_at, last_seen_at, capabilities_json, host_profile_json"

// InsertAgentInstance stores a registration.
func (t *Tx) InsertAgentInstance(ctx context.Context, a *AgentInstance) error {
	caps, _ := json.Marshal(nonNilStrings(a.Capabilities))
	hp := a.HostProfile
	if hp == nil {
		hp = map[string]any{}
	}
	hpj, err := json.Marshal(hp)
	if err != nil {
		return errs.Wrap(errs.APIInvalidRequest, "host profile is not serializable", err)
	}
	if a.RegisteredAt == "" {
		a.RegisteredAt = t.NowText()
	}
	_, err = t.tx.ExecContext(ctx, "INSERT INTO agent_instances("+agentCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		a.ID, a.PrincipalID, a.UserPrincipalID, a.MachineID, a.AgentType, a.AgentName, a.AdapterVersion, a.CoreAPIVersion,
		a.CapabilityLevel, a.Status, a.RegisteredAt, a.LastSeenAt, string(caps), string(hpj))
	return classify(err, "agent registration cannot be stored")
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// GetAgentInstance reads a registration.
func (q Q) GetAgentInstance(ctx context.Context, id string) (*AgentInstance, error) {
	var a AgentInstance
	var caps, hp string
	err := q.q.QueryRowContext(ctx, "SELECT "+agentCols+" FROM agent_instances WHERE id = ?", id).Scan(
		&a.ID, &a.PrincipalID, &a.UserPrincipalID, &a.MachineID, &a.AgentType, &a.AgentName, &a.AdapterVersion, &a.CoreAPIVersion,
		&a.CapabilityLevel, &a.Status, &a.RegisteredAt, &a.LastSeenAt, &caps, &hp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, classify(err, "agent registration cannot be read")
	}
	_ = json.Unmarshal([]byte(caps), &a.Capabilities)
	_ = json.Unmarshal([]byte(hp), &a.HostProfile)
	return &a, nil
}

// UpdateAgentInstance updates status, capability level and capabilities.
func (t *Tx) UpdateAgentInstance(ctx context.Context, id, status string, level int, caps []string) error {
	cj, _ := json.Marshal(nonNilStrings(caps))
	res, err := t.tx.ExecContext(ctx, "UPDATE agent_instances SET status = ?, capability_level = ?, capabilities_json = ? WHERE id = ?",
		status, level, string(cj), id)
	if err != nil {
		return classify(err, "agent registration cannot be updated")
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errs.New(errs.APIAgentNotRegistered, "")
	}
	return nil
}

// TouchAgentInstance records liveness.
func (t *Tx) TouchAgentInstance(ctx context.Context, id string) error {
	_, err := t.tx.ExecContext(ctx, "UPDATE agent_instances SET last_seen_at = ? WHERE id = ?", t.NowText(), id)
	return classify(err, "agent registration cannot be updated")
}

// ListAgentInstances lists registrations for a machine.
func (q Q) ListAgentInstances(ctx context.Context, machineID string) ([]*AgentInstance, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT id FROM agent_instances WHERE machine_id = ? ORDER BY registered_at, id", machineID)
	if err != nil {
		return nil, classify(err, "agent registrations cannot be read")
	}
	var ids []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		ids = append(ids, s)
	}
	rows.Close()
	var out []*AgentInstance
	for _, id := range ids {
		a, err := q.GetAgentInstance(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}
