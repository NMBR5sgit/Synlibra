package storage

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

// PolicyBundle mirrors policy_bundles. ManifestJSON is the canonical bundle
// document exactly as it was verified; the signature covers its digest.
type PolicyBundle struct {
	ID             string
	OrganizationID string
	Sequence       int64
	SchemaVersion  string
	IssuedAt       string
	ReceivedAt     string
	VerifiedAt     *string
	SigningKeyID   string
	ManifestJSON   string
	Signature      []byte
	BundleHash     string
	Status         string
	RejectionCode  *string
}

const bundleCols = `id, organization_id, policy_sequence, schema_version, issued_at, received_at, verified_at, signing_key_id,
	manifest_json, signature, bundle_hash, status, rejection_code`

// InsertPolicyBundle records a verified bundle. The (organization, sequence)
// pair is unique, so a second, different bundle for an accepted sequence is
// an identity conflict rather than a silent replacement.
func (t *Tx) InsertPolicyBundle(ctx context.Context, b *PolicyBundle) error {
	if b.ReceivedAt == "" {
		b.ReceivedAt = t.NowText()
	}
	_, err := t.tx.ExecContext(ctx, "INSERT INTO policy_bundles("+bundleCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
		b.ID, b.OrganizationID, b.Sequence, b.SchemaVersion, b.IssuedAt, b.ReceivedAt, b.VerifiedAt, b.SigningKeyID,
		b.ManifestJSON, b.Signature, b.BundleHash, b.Status, b.RejectionCode)
	if IsConstraint(err) && strings.Contains(err.Error(), "UNIQUE") {
		return errs.Wrap(errs.PolicyRollbackRejected, "a different bundle already holds this policy sequence", err)
	}
	return classify(err, "policy bundle cannot be stored")
}

// SetPolicyBundleStatus moves a bundle between statuses.
func (t *Tx) SetPolicyBundleStatus(ctx context.Context, id, status string) error {
	_, err := t.tx.ExecContext(ctx, "UPDATE policy_bundles SET status = ? WHERE id = ?", status, id)
	return classify(err, "policy bundle cannot be updated")
}

// SupersedeActiveBundles marks every active bundle except keep as superseded.
func (t *Tx) SupersedeActiveBundles(ctx context.Context, keep string) error {
	_, err := t.tx.ExecContext(ctx, "UPDATE policy_bundles SET status = 'superseded' WHERE status = 'active' AND id <> ?", keep)
	return classify(err, "policy bundle cannot be updated")
}

func scanBundle(row interface{ Scan(...any) error }) (*PolicyBundle, error) {
	var b PolicyBundle
	err := row.Scan(&b.ID, &b.OrganizationID, &b.Sequence, &b.SchemaVersion, &b.IssuedAt, &b.ReceivedAt, &b.VerifiedAt, &b.SigningKeyID,
		&b.ManifestJSON, &b.Signature, &b.BundleHash, &b.Status, &b.RejectionCode)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, classify(err, "policy bundle cannot be read")
	}
	return &b, nil
}

// GetPolicyBundle reads one bundle.
func (q Q) GetPolicyBundle(ctx context.Context, id string) (*PolicyBundle, error) {
	return scanBundle(q.q.QueryRowContext(ctx, "SELECT "+bundleCols+" FROM policy_bundles WHERE id = ?", id))
}

// GetPolicyBundleBySequence reads the bundle recorded for a sequence.
func (q Q) GetPolicyBundleBySequence(ctx context.Context, org string, seq int64) (*PolicyBundle, error) {
	return scanBundle(q.q.QueryRowContext(ctx, "SELECT "+bundleCols+" FROM policy_bundles WHERE organization_id = ? AND policy_sequence = ?", org, seq))
}

// ActivePolicyBundle returns the bundle the policy state points at, or nil.
func (q Q) ActivePolicyBundle(ctx context.Context) (*PolicyBundle, error) {
	return scanBundle(q.q.QueryRowContext(ctx, "SELECT "+prefixCols("b.", bundleCols)+` FROM policy_bundles b
		JOIN policy_state s ON s.active_bundle_id = b.id WHERE s.singleton_id = 1`))
}

func prefixCols(prefix, cols string) string {
	parts := strings.Split(cols, ",")
	for i, p := range parts {
		parts[i] = prefix + strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}
