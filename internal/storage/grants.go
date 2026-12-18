package storage

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

// Grant mirrors permission_grants (AUTHZ §5.1, positive grants only).
type Grant struct {
	ID               string  `json:"grant_id"`
	PrincipalID      string  `json:"principal_id"`
	Permission       string  `json:"permission"`
	ScopeType        string  `json:"scope_type"`
	ScopeID          *string `json:"scope_id"`
	ResourceID       *string `json:"resource_id"`
	GrantSource      string  `json:"grant_source"`
	GrantedBy        *string `json:"granted_by"`
	AuthorityGrantID *string `json:"authority_grant_id"`
	CreatedAt        string  `json:"created_at"`
	ExpiresAt        *string `json:"expires_at"`
	RevokedAt        *string `json:"revoked_at"`
	RevokedBy        *string `json:"revoked_by"`
	RevocationReason *string `json:"revocation_reason"`
}

const grantCols = `id, principal_id, permission, scope_type, scope_id, resource_id, grant_source, granted_by, authority_grant_id,
	created_at, expires_at, revoked_at, revoked_by, revocation_reason`

func scanGrant(row interface{ Scan(...any) error }) (*Grant, error) {
	var g Grant
	err := row.Scan(&g.ID, &g.PrincipalID, &g.Permission, &g.ScopeType, &g.ScopeID, &g.ResourceID, &g.GrantSource, &g.GrantedBy,
		&g.AuthorityGrantID, &g.CreatedAt, &g.ExpiresAt, &g.RevokedAt, &g.RevokedBy, &g.RevocationReason)
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// InsertGrant stores a grant.
func (t *Tx) InsertGrant(ctx context.Context, g *Grant) error {
	if g.CreatedAt == "" {
		g.CreatedAt = t.NowText()
	}
	_, err := t.tx.ExecContext(ctx, "INSERT INTO permission_grants("+grantCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		g.ID, g.PrincipalID, g.Permission, g.ScopeType, g.ScopeID, g.ResourceID, g.GrantSource, g.GrantedBy, g.AuthorityGrantID,
		g.CreatedAt, g.ExpiresAt, g.RevokedAt, g.RevokedBy, g.RevocationReason)
	return classify(err, "grant cannot be stored")
}

// GetGrant returns a grant or nil.
func (q Q) GetGrant(ctx context.Context, id string) (*Grant, error) {
	g, err := scanGrant(q.q.QueryRowContext(ctx, "SELECT "+grantCols+" FROM permission_grants WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return g, classify(err, "grant cannot be read")
}

// RevokeGrant revokes a grant; already-revoked grants report false.
func (t *Tx) RevokeGrant(ctx context.Context, id, by, reason string) (bool, error) {
	res, err := t.tx.ExecContext(ctx, `UPDATE permission_grants SET revoked_at = ?, revoked_by = ?, revocation_reason = ?
		WHERE id = ? AND revoked_at IS NULL`, t.NowText(), by, reason, id)
	if err != nil {
		return false, classify(err, "grant cannot be revoked")
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RevokeDependentGrants revokes all live grants whose authority_grant_id is
// (transitively) id. Returns the revoked IDs.
func (t *Tx) RevokeDependentGrants(ctx context.Context, id, by string) ([]string, error) {
	rows, err := t.tx.QueryContext(ctx, `WITH RECURSIVE dep(id) AS (
		SELECT id FROM permission_grants WHERE authority_grant_id = ?
		UNION SELECT g.id FROM permission_grants g JOIN dep ON g.authority_grant_id = dep.id)
		SELECT dep.id FROM dep JOIN permission_grants g ON g.id = dep.id WHERE g.revoked_at IS NULL ORDER BY dep.id`, id)
	if err != nil {
		return nil, classify(err, "dependent grants cannot be read")
	}
	var list []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		list = append(list, s)
	}
	rows.Close()
	for _, g := range list {
		if _, err := t.RevokeGrant(ctx, g, by, "authority_revoked"); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// GrantFilter selects grants.
type GrantFilter struct {
	PrincipalIDs   []string
	Permission     string
	ResourceID     *string
	IncludeRevoked bool
	Limit          int
}

// ListGrants returns grants matching f ordered by id. Expiry is evaluated by
// the authorization engine (it needs the request's "now").
func (q Q) ListGrants(ctx context.Context, f GrantFilter) ([]*Grant, error) {
	var sb strings.Builder
	sb.WriteString("SELECT " + grantCols + " FROM permission_grants WHERE 1=1")
	var args []any
	if f.PrincipalIDs != nil {
		if len(f.PrincipalIDs) == 0 {
			return nil, nil
		}
		sb.WriteString(" AND principal_id IN (" + placeholders(len(f.PrincipalIDs)) + ")")
		for _, p := range f.PrincipalIDs {
			args = append(args, p)
		}
	}
	if f.Permission != "" {
		sb.WriteString(" AND permission = ?")
		args = append(args, f.Permission)
	}
	if f.ResourceID != nil {
		sb.WriteString(" AND resource_id = ?")
		args = append(args, *f.ResourceID)
	}
	if !f.IncludeRevoked {
		sb.WriteString(" AND revoked_at IS NULL")
	}
	sb.WriteString(" ORDER BY id")
	if f.Limit > 0 {
		sb.WriteString(" LIMIT ?")
		args = append(args, f.Limit)
	}
	rows, err := q.q.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, classify(err, "grants cannot be read")
	}
	defer rows.Close()
	var out []*Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, classify(err, "grants cannot be read")
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// Generations returns the authorization generation (advanced by triggers on
// every authorization-relevant change, migration 0002) and the policy
// generation, in one statement so both come from the same snapshot.
func (q Q) Generations(ctx context.Context) (authz, policy int64, err error) {
	err = q.q.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT CAST(value_json AS INTEGER) FROM core_settings WHERE key = 'authorization.generation'), 0),
		COALESCE((SELECT policy_generation FROM policy_state WHERE singleton_id = 1), 0)`).Scan(&authz, &policy)
	return authz, policy, classify(err, "authorization generations cannot be read")
}

// PolicyState mirrors the policy_state singleton.
type PolicyState struct {
	OrganizationID    *string
	ActiveBundleID    *string
	ActiveSequence    int64
	PolicyGeneration  int64
	LastVerifiedAt    *string
	FreshnessDeadline *string
}

// GetPolicyState returns the singleton (zero state if absent).
func (q Q) GetPolicyState(ctx context.Context) (*PolicyState, error) {
	var p PolicyState
	err := q.q.QueryRowContext(ctx, `SELECT organization_id, active_bundle_id, active_sequence, policy_generation, last_verified_at, freshness_deadline
		FROM policy_state WHERE singleton_id = 1`).Scan(&p.OrganizationID, &p.ActiveBundleID, &p.ActiveSequence, &p.PolicyGeneration, &p.LastVerifiedAt, &p.FreshnessDeadline)
	if errors.Is(err, sql.ErrNoRows) {
		return &PolicyState{}, nil
	}
	return &p, classify(err, "policy state cannot be read")
}

// PutPolicyState upserts the singleton. The DB trigger rejects sequence rollback.
func (t *Tx) PutPolicyState(ctx context.Context, p *PolicyState) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO policy_state(singleton_id, organization_id, active_bundle_id, active_sequence, policy_generation,
		last_verified_at, freshness_deadline, updated_at) VALUES (1,?,?,?,?,?,?,?)
		ON CONFLICT(singleton_id) DO UPDATE SET organization_id=excluded.organization_id, active_bundle_id=excluded.active_bundle_id,
		active_sequence=excluded.active_sequence, policy_generation=excluded.policy_generation, last_verified_at=excluded.last_verified_at,
		freshness_deadline=excluded.freshness_deadline, updated_at=excluded.updated_at`,
		p.OrganizationID, p.ActiveBundleID, p.ActiveSequence, p.PolicyGeneration, p.LastVerifiedAt, p.FreshnessDeadline, t.NowText())
	if IsConstraint(err) && strings.Contains(err.Error(), "rollback") {
		return errs.Wrap(errs.PolicyRollbackRejected, "", err)
	}
	return classify(err, "policy state cannot be written")
}
