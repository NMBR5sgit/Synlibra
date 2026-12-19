package storage

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

// Transfer mirrors the transfers table (API §13).
type Transfer struct {
	ID              string
	PrincipalID     string
	AgentInstanceID *string
	ConnectionID    string
	Direction       string
	Purpose         string
	ContentSize     int64
	SHA256          string
	MediaType       string
	ReceivedBytes   int64
	NextChunkIndex  int64
	Status          string
	SourceBlob      *string
	CreatedAt       string
	ExpiresAt       string
	FinishedAt      *string
}

const transferCols = `id, principal_id, agent_instance_id, connection_id, direction, purpose, content_size, sha256, media_type,
	received_bytes, next_chunk_index, status, source_blob, created_at, expires_at, finished_at`

// InsertTransfer stores a new open transfer. CreatedAt is set by the caller
// together with ExpiresAt.
func (t *Tx) InsertTransfer(ctx context.Context, x *Transfer) error {
	_, err := t.tx.ExecContext(ctx, "INSERT INTO transfers("+transferCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		x.ID, x.PrincipalID, x.AgentInstanceID, x.ConnectionID, x.Direction, x.Purpose, x.ContentSize, x.SHA256, x.MediaType,
		x.ReceivedBytes, x.NextChunkIndex, x.Status, x.SourceBlob, x.CreatedAt, x.ExpiresAt, x.FinishedAt)
	return classify(err, "transfer cannot be stored")
}

// GetTransfer returns a transfer or nil.
func (q Q) GetTransfer(ctx context.Context, id string) (*Transfer, error) {
	var x Transfer
	err := q.q.QueryRowContext(ctx, "SELECT "+transferCols+" FROM transfers WHERE id = ?", id).Scan(&x.ID, &x.PrincipalID,
		&x.AgentInstanceID, &x.ConnectionID, &x.Direction, &x.Purpose, &x.ContentSize, &x.SHA256, &x.MediaType,
		&x.ReceivedBytes, &x.NextChunkIndex, &x.Status, &x.SourceBlob, &x.CreatedAt, &x.ExpiresAt, &x.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, classify(err, "transfer cannot be read")
	}
	return &x, nil
}

// AdvanceTransfer records an accepted upload chunk by compare-and-swap on
// the chunk index, so concurrent duplicates cannot both advance.
func (t *Tx) AdvanceTransfer(ctx context.Context, id string, expectIndex, received int64) error {
	res, err := t.tx.ExecContext(ctx, `UPDATE transfers SET next_chunk_index = next_chunk_index + 1, received_bytes = ?
		WHERE id = ? AND status = 'open' AND next_chunk_index = ?`, received, id, expectIndex)
	if err != nil {
		return classify(err, "transfer cannot be updated")
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errs.New(errs.TransferInvalidChunk, "the transfer changed concurrently")
	}
	return nil
}

// CloseTransfer moves an open transfer to a final status; blob is recorded
// for finished uploads.
func (t *Tx) CloseTransfer(ctx context.Context, id, status string, blob *string) error {
	res, err := t.tx.ExecContext(ctx, `UPDATE transfers SET status = ?, source_blob = coalesce(?, source_blob), finished_at = ?
		WHERE id = ? AND status = 'open'`, status, blob, t.NowText(), id)
	if err != nil {
		return classify(err, "transfer cannot be updated")
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errs.New(errs.TransferNotFound, "the transfer is not open")
	}
	return nil
}

// ExpiredTransfers lists open transfers whose expiry is at or before now.
func (q Q) ExpiredTransfers(ctx context.Context, now string, limit int) ([]string, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT id FROM transfers WHERE status = 'open' AND expires_at <= ? ORDER BY expires_at LIMIT ?`, now, limit)
	if err != nil {
		return nil, classify(err, "transfers cannot be listed")
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, classify(err, "transfers cannot be listed")
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// TrustAnchor mirrors trust_anchors.
type TrustAnchor struct {
	ID             string  `json:"id"`
	OrganizationID *string `json:"organization_id"`
	Kind           string  `json:"anchor_kind"`
	KeyID          string  `json:"key_id"`
	Algorithm      string  `json:"algorithm"`
	PublicKey      []byte  `json:"-"`
	PublisherID    *string `json:"publisher_id"`
	Status         string  `json:"status"`
	ValidFrom      string  `json:"valid_from"`
	ValidUntil     *string `json:"valid_until"`
	IntroducedBy   *string `json:"introduced_by_key_id"`
	CreatedAt      string  `json:"created_at"`
	UpdatedAt      string  `json:"updated_at"`
}

const anchorCols = `id, organization_id, anchor_kind, key_id, algorithm, public_key, publisher_id, status, valid_from, valid_until,
	introduced_by_key_id, created_at, updated_at`

// InsertTrustAnchor stores a trust anchor. A duplicate key ID in the same
// organization (or locally) is an identity conflict.
func (t *Tx) InsertTrustAnchor(ctx context.Context, a *TrustAnchor) error {
	a.CreatedAt, a.UpdatedAt = t.NowText(), t.NowText()
	_, err := t.tx.ExecContext(ctx, "INSERT INTO trust_anchors("+anchorCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
		a.ID, a.OrganizationID, a.Kind, a.KeyID, a.Algorithm, a.PublicKey, a.PublisherID, a.Status, a.ValidFrom, a.ValidUntil,
		a.IntroducedBy, a.CreatedAt, a.UpdatedAt)
	if IsConstraint(err) && strings.Contains(err.Error(), "UNIQUE") {
		return errs.Wrap(errs.ResourceIdentityConflict, "a trust anchor with this key ID already exists", err)
	}
	return classify(err, "trust anchor cannot be stored")
}

// SetTrustAnchorStatus changes an anchor's status (revocation is final; the
// schema trigger rejects changes to a revoked anchor).
func (t *Tx) SetTrustAnchorStatus(ctx context.Context, id, status string) error {
	res, err := t.tx.ExecContext(ctx, `UPDATE trust_anchors SET status = ?, updated_at = ? WHERE id = ?`, status, t.NowText(), id)
	if err != nil {
		return classify(err, "trust anchor cannot be updated")
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errs.New(errs.ResourceNotFound, "trust anchor not found")
	}
	return nil
}

func scanAnchors(rows *sql.Rows) ([]TrustAnchor, error) {
	defer rows.Close()
	var out []TrustAnchor
	for rows.Next() {
		var a TrustAnchor
		if err := rows.Scan(&a.ID, &a.OrganizationID, &a.Kind, &a.KeyID, &a.Algorithm, &a.PublicKey, &a.PublisherID, &a.Status,
			&a.ValidFrom, &a.ValidUntil, &a.IntroducedBy, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, classify(err, "trust anchors cannot be read")
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// TrustAnchorsByKey returns every anchor (local and organizational) with
// the given key ID.
func (q Q) TrustAnchorsByKey(ctx context.Context, keyID string) ([]TrustAnchor, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+anchorCols+" FROM trust_anchors WHERE key_id = ? ORDER BY id", keyID)
	if err != nil {
		return nil, classify(err, "trust anchors cannot be read")
	}
	return scanAnchors(rows)
}

// ListTrustAnchors returns all anchors ordered by creation.
func (q Q) ListTrustAnchors(ctx context.Context) ([]TrustAnchor, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+anchorCols+" FROM trust_anchors ORDER BY created_at, id")
	if err != nil {
		return nil, classify(err, "trust anchors cannot be read")
	}
	return scanAnchors(rows)
}

// ImportJob mirrors import_jobs (with the v3 columns).
type ImportJob struct {
	ID                   string
	PackageHash          string
	Source               string
	Operation            string
	Status               string
	ValidationReportJSON *string
	CreatedAt            string
	UpdatedAt            string
	CreatedBy            string
	CommittedAt          *string
	AgentInstanceID      *string
	PackageBlob          *string
	OptionsHash          *string
	ExpiresAt            *string
}

const importCols = `id, package_hash, source, operation, status, validation_report_json, created_at, updated_at, created_by,
	committed_at, agent_instance_id, package_blob, options_hash, expires_at`

// InsertImportJob stores an import job.
func (t *Tx) InsertImportJob(ctx context.Context, j *ImportJob) error {
	j.CreatedAt, j.UpdatedAt = t.NowText(), t.NowText()
	_, err := t.tx.ExecContext(ctx, "INSERT INTO import_jobs("+importCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		j.ID, j.PackageHash, j.Source, j.Operation, j.Status, j.ValidationReportJSON, j.CreatedAt, j.UpdatedAt, j.CreatedBy,
		j.CommittedAt, j.AgentInstanceID, j.PackageBlob, j.OptionsHash, j.ExpiresAt)
	return classify(err, "import job cannot be stored")
}

// GetImportJob returns an import job or nil.
func (q Q) GetImportJob(ctx context.Context, id string) (*ImportJob, error) {
	var j ImportJob
	err := q.q.QueryRowContext(ctx, "SELECT "+importCols+" FROM import_jobs WHERE id = ?", id).Scan(&j.ID, &j.PackageHash,
		&j.Source, &j.Operation, &j.Status, &j.ValidationReportJSON, &j.CreatedAt, &j.UpdatedAt, &j.CreatedBy, &j.CommittedAt,
		&j.AgentInstanceID, &j.PackageBlob, &j.OptionsHash, &j.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, classify(err, "import job cannot be read")
	}
	return &j, nil
}

// CommittedImportByPackageHash returns the newest committed import job for
// a package hash, or nil when this exact package was never committed here.
// The organization sync uses it to skip packages it already installed (R-25).
func (q Q) CommittedImportByPackageHash(ctx context.Context, hash string) (*ImportJob, error) {
	var j ImportJob
	err := q.q.QueryRowContext(ctx, "SELECT "+importCols+" FROM import_jobs WHERE package_hash = ? AND status = 'committed' ORDER BY created_at DESC, id DESC LIMIT 1", hash).
		Scan(&j.ID, &j.PackageHash, &j.Source, &j.Operation, &j.Status, &j.ValidationReportJSON, &j.CreatedAt, &j.UpdatedAt, &j.CreatedBy, &j.CommittedAt,
			&j.AgentInstanceID, &j.PackageBlob, &j.OptionsHash, &j.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, classify(err, "import job cannot be read")
	}
	return &j, nil
}

// SetImportJobStatus moves a job from one status to another
// (compare-and-swap, so a validated import commits at most once).
func (t *Tx) SetImportJobStatus(ctx context.Context, id, from, to string) error {
	var committed any
	if to == "committed" {
		committed = t.NowText()
	}
	res, err := t.tx.ExecContext(ctx, `UPDATE import_jobs SET status = ?, updated_at = ?, committed_at = coalesce(?, committed_at)
		WHERE id = ? AND status = ?`, to, t.NowText(), committed, id, from)
	if err != nil {
		return classify(err, "import job cannot be updated")
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errs.New(errs.PackageInvalid, "the validated import is no longer applicable")
	}
	return nil
}

// Provenance mirrors resource_provenance (RPS §13).
type Provenance struct {
	RevisionID               string  `json:"revision_id"`
	ResourceID               string  `json:"resource_id"`
	ImportJobID              string  `json:"import_job_id"`
	Operation                string  `json:"operation"`
	PackageID                string  `json:"package_id"`
	PackageVersion           string  `json:"package_version"`
	PublisherID              string  `json:"publisher_id"`
	OriginalResourceID       string  `json:"original_resource_id"`
	OriginalRevisionID       string  `json:"original_revision_id"`
	OriginalRevisionSequence int64   `json:"original_revision_sequence"`
	PackageHash              string  `json:"package_hash"`
	ManifestDigest           string  `json:"manifest_digest"`
	SignatureKeyID           *string `json:"signature_key_id"`
	SignatureResult          string  `json:"signature_result"`
	TrustDecision            string  `json:"trust_decision"`
	ImportedBy               string  `json:"imported_by"`
	AgentInstanceID          *string `json:"agent_instance_id"`
	ImportedAt               string  `json:"imported_at"`
}

const provenanceCols = `revision_id, resource_id, import_job_id, operation, package_id, package_version, publisher_id,
	original_resource_id, original_revision_id, original_revision_sequence, package_hash, manifest_digest, signature_key_id,
	signature_result, trust_decision, imported_by, agent_instance_id, imported_at`

// InsertProvenance records the origin of an imported revision.
func (t *Tx) InsertProvenance(ctx context.Context, p *Provenance) error {
	p.ImportedAt = t.NowText()
	_, err := t.tx.ExecContext(ctx, "INSERT INTO resource_provenance("+provenanceCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		p.RevisionID, p.ResourceID, p.ImportJobID, p.Operation, p.PackageID, p.PackageVersion, p.PublisherID,
		p.OriginalResourceID, p.OriginalRevisionID, p.OriginalRevisionSequence, p.PackageHash, p.ManifestDigest, p.SignatureKeyID,
		p.SignatureResult, p.TrustDecision, p.ImportedBy, p.AgentInstanceID, p.ImportedAt)
	return classify(err, "provenance cannot be stored")
}

// LocalStorageBytes is the managed storage used by local (non-organization)
// resources: every revision's content plus each attachment blob they
// reference, counted once (R-28). Organization content is the organization's
// own and never counts against its quota.
func (q Q) LocalStorageBytes(ctx context.Context) (int64, error) {
	var n int64
	err := q.q.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT SUM(v.content_size) FROM resource_revisions v JOIN resources r ON r.id = v.resource_id
			WHERE r.organization_id IS NULL), 0)
		+ COALESCE((SELECT SUM(b.size_bytes) FROM blobs b WHERE b.sha256 IN (
			SELECT rb.blob_sha256 FROM revision_blob_refs rb JOIN resource_revisions v ON v.id = rb.revision_id
			JOIN resources r ON r.id = v.resource_id WHERE r.organization_id IS NULL)), 0)`).Scan(&n)
	if err != nil {
		return 0, classify(err, "storage usage cannot be read")
	}
	return n, nil
}

// OrgInstalled is an organization resource and the packages that installed or
// updated it (the package→resource registry of R-25 §6).
type OrgInstalled struct {
	ResourceID string
	State      string
	Hashes     []string
}

// OrgPackageResources lists organization-owned resources that importedBy
// installed from packages, with every package hash that touched each. Personal
// resources are never included: they have no organization.
func (q Q) OrgPackageResources(ctx context.Context, importedBy string) ([]OrgInstalled, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT r.id, r.lifecycle_state, p.package_hash
		FROM resource_provenance p JOIN resources r ON r.id = p.resource_id
		WHERE r.organization_id IS NOT NULL AND p.imported_by = ?
		GROUP BY r.id, p.package_hash ORDER BY r.id, p.package_hash`, importedBy)
	if err != nil {
		return nil, classify(err, "organization package resources cannot be read")
	}
	defer rows.Close()
	var out []OrgInstalled
	for rows.Next() {
		var id, state, hash string
		if err := rows.Scan(&id, &state, &hash); err != nil {
			return nil, classify(err, "organization package resources cannot be read")
		}
		if n := len(out); n > 0 && out[n-1].ResourceID == id {
			out[n-1].Hashes = append(out[n-1].Hashes, hash)
		} else {
			out = append(out, OrgInstalled{ResourceID: id, State: state, Hashes: []string{hash}})
		}
	}
	return out, rows.Err()
}

// ProvenanceOfResource returns a resource's provenance records, oldest first.
func (q Q) ProvenanceOfResource(ctx context.Context, resourceID string) ([]Provenance, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+provenanceCols+" FROM resource_provenance WHERE resource_id = ? ORDER BY imported_at, revision_id", resourceID)
	if err != nil {
		return nil, classify(err, "provenance cannot be read")
	}
	defer rows.Close()
	var out []Provenance
	for rows.Next() {
		var p Provenance
		if err := rows.Scan(&p.RevisionID, &p.ResourceID, &p.ImportJobID, &p.Operation, &p.PackageID, &p.PackageVersion,
			&p.PublisherID, &p.OriginalResourceID, &p.OriginalRevisionID, &p.OriginalRevisionSequence, &p.PackageHash,
			&p.ManifestDigest, &p.SignatureKeyID, &p.SignatureResult, &p.TrustDecision, &p.ImportedBy, &p.AgentInstanceID,
			&p.ImportedAt); err != nil {
			return nil, classify(err, "provenance cannot be read")
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
