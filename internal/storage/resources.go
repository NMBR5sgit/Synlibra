package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

// Resource mirrors the resources table.
type Resource struct {
	ID                string  `json:"id"`
	Type              string  `json:"type"`
	OwnerPrincipalID  string  `json:"owner_principal_id"`
	Scope             string  `json:"scope"`
	OrganizationID    *string `json:"organization_id"`
	LifecycleState    string  `json:"lifecycle_state"`
	TrustLevel        string  `json:"trust_level"`
	CurrentRevisionID *string `json:"current_revision_id"`
	CreatedAt         string  `json:"created_at"`
	UpdatedAt         string  `json:"updated_at"`
	DeletedAt         *string `json:"deleted_at"`
	CreatedBy         string  `json:"created_by"`
	UpdatedBy         string  `json:"updated_by"`
}

const resourceCols = `id, resource_type, owner_principal_id, scope, organization_id, lifecycle_state, trust_level,
	current_revision_id, created_at, updated_at, deleted_at, created_by, updated_by`

func scanResource(row interface{ Scan(...any) error }) (*Resource, error) {
	var r Resource
	err := row.Scan(&r.ID, &r.Type, &r.OwnerPrincipalID, &r.Scope, &r.OrganizationID, &r.LifecycleState, &r.TrustLevel,
		&r.CurrentRevisionID, &r.CreatedAt, &r.UpdatedAt, &r.DeletedAt, &r.CreatedBy, &r.UpdatedBy)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// Revision mirrors resource_revisions.
type Revision struct {
	ID                   string  `json:"id"`
	ResourceID           string  `json:"resource_id"`
	Sequence             int64   `json:"revision_sequence"`
	ParentRevisionID     *string `json:"parent_revision_id"`
	SchemaVersion        string  `json:"schema_version"`
	ResourceVersion      string  `json:"resource_version"`
	ContentFormat        string  `json:"content_format"`
	ContentJSON          *string `json:"-"`
	ContentBlobHash      *string `json:"content_blob_hash"`
	ContentHash          string  `json:"content_hash"`
	ContentSize          int64   `json:"content_size"`
	RetrievalJSON        string  `json:"-"`
	CreatedAt            string  `json:"created_at"`
	CreatedBy            string  `json:"created_by"`
	ChangeReason         string  `json:"change_reason"`
	ValidationStatus     string  `json:"validation_status"`
	ValidationReportJSON *string `json:"-"`
}

const revisionCols = `id, resource_id, revision_sequence, parent_revision_id, schema_version, resource_version, content_format,
	content_json, content_blob_hash, content_hash, content_size, retrieval_json, created_at, created_by, change_reason,
	validation_status, validation_report_json`

func scanRevision(row interface{ Scan(...any) error }) (*Revision, error) {
	var v Revision
	err := row.Scan(&v.ID, &v.ResourceID, &v.Sequence, &v.ParentRevisionID, &v.SchemaVersion, &v.ResourceVersion, &v.ContentFormat,
		&v.ContentJSON, &v.ContentBlobHash, &v.ContentHash, &v.ContentSize, &v.RetrievalJSON, &v.CreatedAt, &v.CreatedBy, &v.ChangeReason,
		&v.ValidationStatus, &v.ValidationReportJSON)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// InsertResource inserts a resource row (current_revision_id must be nil).
func (t *Tx) InsertResource(ctx context.Context, r *Resource) error {
	r.CreatedAt, r.UpdatedAt = t.NowText(), t.NowText()
	_, err := t.tx.ExecContext(ctx, "INSERT INTO resources("+resourceCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
		r.ID, r.Type, r.OwnerPrincipalID, r.Scope, r.OrganizationID, r.LifecycleState, r.TrustLevel,
		r.CurrentRevisionID, r.CreatedAt, r.UpdatedAt, r.DeletedAt, r.CreatedBy, r.UpdatedBy)
	if IsConstraint(err) && strings.Contains(err.Error(), "UNIQUE") {
		return errs.Wrap(errs.ResourceIdentityConflict, "a resource with this identifier already exists", err)
	}
	return classify(err, "resource cannot be stored")
}

// InsertRevision inserts an immutable revision.
func (t *Tx) InsertRevision(ctx context.Context, v *Revision) error {
	v.CreatedAt = t.NowText()
	_, err := t.tx.ExecContext(ctx, "INSERT INTO resource_revisions("+revisionCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		v.ID, v.ResourceID, v.Sequence, v.ParentRevisionID, v.SchemaVersion, v.ResourceVersion, v.ContentFormat,
		v.ContentJSON, v.ContentBlobHash, v.ContentHash, v.ContentSize, v.RetrievalJSON, v.CreatedAt, v.CreatedBy, v.ChangeReason,
		v.ValidationStatus, v.ValidationReportJSON)
	if IsConstraint(err) && strings.Contains(err.Error(), "UNIQUE") {
		return errs.Wrap(errs.ResourceRevisionConflict, "", err)
	}
	return classify(err, "revision cannot be stored")
}

// SetCurrentRevision atomically moves the current-revision pointer, only if
// it still equals expectedPrev (nil for first revision). Mismatch is a conflict.
func (t *Tx) SetCurrentRevision(ctx context.Context, resourceID, revisionID string, expectedPrev *string, by string) error {
	res, err := t.tx.ExecContext(ctx, `UPDATE resources SET current_revision_id = ?, updated_at = ?, updated_by = ?
		WHERE id = ? AND current_revision_id IS ?`, revisionID, t.NowText(), by, resourceID, expectedPrev)
	if err != nil {
		return classify(err, "current revision cannot be updated")
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errs.New(errs.ResourceRevisionConflict, "")
	}
	return nil
}

// SetLifecycleState changes lifecycle (with optimistic revision check when expectedRev != nil).
func (t *Tx) SetLifecycleState(ctx context.Context, resourceID, state string, expectedRev *string, by string) error {
	var deletedAt any
	if state == "deleted" {
		deletedAt = t.NowText()
	}
	q := `UPDATE resources SET lifecycle_state = ?, deleted_at = ?, updated_at = ?, updated_by = ? WHERE id = ?`
	args := []any{state, deletedAt, t.NowText(), by, resourceID}
	if expectedRev != nil {
		q += " AND current_revision_id = ?"
		args = append(args, *expectedRev)
	}
	res, err := t.tx.ExecContext(ctx, q, args...)
	if err != nil {
		return classify(err, "lifecycle state cannot be updated")
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errs.New(errs.ResourceRevisionConflict, "")
	}
	return nil
}

// SetTrustLevel changes a resource trust level (authorization is the caller's job).
func (t *Tx) SetTrustLevel(ctx context.Context, resourceID, trust, by string) error {
	_, err := t.tx.ExecContext(ctx, "UPDATE resources SET trust_level = ?, updated_at = ?, updated_by = ? WHERE id = ?", trust, t.NowText(), by, resourceID)
	return classify(err, "trust level cannot be updated")
}

// SetIndexTier updates the derived index tier of a resource. The tier depends
// on the trust level, so a trust change must re-derive it.
func (t *Tx) SetIndexTier(ctx context.Context, resourceID string, tier int) error {
	_, err := t.tx.ExecContext(ctx, "UPDATE resource_index SET tier = ? WHERE resource_id = ?", tier, resourceID)
	return classify(err, "retrieval index cannot be updated")
}

// GetResource returns a resource or nil.
func (q Q) GetResource(ctx context.Context, id string) (*Resource, error) {
	r, err := scanResource(q.q.QueryRowContext(ctx, "SELECT "+resourceCols+" FROM resources WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, classify(err, "resource cannot be read")
}

// GetResources returns resources by IDs (missing IDs are skipped).
func (q Q) GetResources(ctx context.Context, idList []string) (map[string]*Resource, error) {
	out := map[string]*Resource{}
	for start := 0; start < len(idList); start += 500 {
		end := min(start+500, len(idList))
		chunk := idList[start:end]
		args := make([]any, len(chunk))
		for i, s := range chunk {
			args[i] = s
		}
		rows, err := q.q.QueryContext(ctx, "SELECT "+resourceCols+" FROM resources WHERE id IN ("+placeholders(len(chunk))+")", args...)
		if err != nil {
			return nil, classify(err, "resources cannot be read")
		}
		for rows.Next() {
			r, err := scanResource(rows)
			if err != nil {
				rows.Close()
				return nil, classify(err, "resources cannot be read")
			}
			out[r.ID] = r
		}
		rows.Close()
	}
	return out, nil
}

// GetRevision returns a revision or nil.
func (q Q) GetRevision(ctx context.Context, id string) (*Revision, error) {
	v, err := scanRevision(q.q.QueryRowContext(ctx, "SELECT "+revisionCols+" FROM resource_revisions WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return v, classify(err, "revision cannot be read")
}

// ListRevisions returns revision metadata for a resource, newest first.
func (q Q) ListRevisions(ctx context.Context, resourceID string, limit int) ([]*Revision, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := q.q.QueryContext(ctx, "SELECT "+revisionCols+" FROM resource_revisions WHERE resource_id = ? ORDER BY revision_sequence DESC LIMIT ?", resourceID, limit)
	if err != nil {
		return nil, classify(err, "revisions cannot be read")
	}
	defer rows.Close()
	var out []*Revision
	for rows.Next() {
		v, err := scanRevision(rows)
		if err != nil {
			return nil, classify(err, "revisions cannot be read")
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// MaxRevisionSequence returns the highest revision sequence of a resource.
func (q Q) MaxRevisionSequence(ctx context.Context, resourceID string) (int64, error) {
	var s int64
	err := q.q.QueryRowContext(ctx, "SELECT ifnull(max(revision_sequence),0) FROM resource_revisions WHERE resource_id = ?", resourceID).Scan(&s)
	return s, classify(err, "revision sequence cannot be read")
}

// IndexEntry is the derived retrieval index row for a resource's current revision.
type IndexEntry struct {
	ResourceID  string
	RevisionID  string
	Name        string
	NameFold    string
	Category    *string
	Tags        []string
	Tier        int
	Priority    int
	ContentSize int64
	Terms       []string
	// RevisionSequence and ResourceVersion are read from the current
	// revision by GetIndex and ListCandidates (not written by UpsertIndex).
	RevisionSequence int64
	ResourceVersion  string
}

// UpsertIndex replaces the derived index row and its term postings.
func (t *Tx) UpsertIndex(ctx context.Context, e *IndexEntry) error {
	tags, _ := json.Marshal(nonNilStrings(e.Tags))
	_, err := t.tx.ExecContext(ctx, `INSERT INTO resource_index(resource_id, revision_id, name, name_fold, category, tags_json, tier, priority, content_size, terms)
		VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(resource_id) DO UPDATE SET revision_id=excluded.revision_id, name=excluded.name,
		name_fold=excluded.name_fold, category=excluded.category, tags_json=excluded.tags_json, tier=excluded.tier,
		priority=excluded.priority, content_size=excluded.content_size, terms=excluded.terms`,
		e.ResourceID, e.RevisionID, e.Name, e.NameFold, e.Category, string(tags), e.Tier, e.Priority, e.ContentSize, strings.Join(e.Terms, " "))
	if err != nil {
		return classify(err, "retrieval index cannot be updated")
	}
	if _, err := t.tx.ExecContext(ctx, "DELETE FROM resource_index_terms WHERE resource_id = ?", e.ResourceID); err != nil {
		return classify(err, "retrieval index cannot be updated")
	}
	seen := map[string]bool{}
	for _, term := range e.Terms {
		if term == "" || seen[term] {
			continue
		}
		seen[term] = true
		if _, err := t.tx.ExecContext(ctx, "INSERT INTO resource_index_terms(term, resource_id) VALUES (?,?)", term, e.ResourceID); err != nil {
			return classify(err, "retrieval index cannot be updated")
		}
	}
	return nil
}

// GetIndex returns the derived index row for a resource.
func (q Q) GetIndex(ctx context.Context, resourceID string) (*IndexEntry, error) {
	var e IndexEntry
	var tags, terms string
	err := q.q.QueryRowContext(ctx, `SELECT i.resource_id, i.revision_id, i.name, i.name_fold, i.category, i.tags_json, i.tier, i.priority, i.content_size, i.terms,
		v.revision_sequence, v.resource_version FROM resource_index i JOIN resource_revisions v ON v.id = i.revision_id WHERE i.resource_id = ?`, resourceID).
		Scan(&e.ResourceID, &e.RevisionID, &e.Name, &e.NameFold, &e.Category, &tags, &e.Tier, &e.Priority, &e.ContentSize, &terms, &e.RevisionSequence, &e.ResourceVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, classify(err, "retrieval index cannot be read")
	}
	_ = json.Unmarshal([]byte(tags), &e.Tags)
	if terms != "" {
		e.Terms = strings.Split(terms, " ")
	}
	return &e, nil
}

// Candidate is a joined resource + index row used by retrieval.
type Candidate struct {
	Resource *Resource
	Index    *IndexEntry
}

// ListFilter selects resources for listing/retrieval. Authorization filtering is
// applied by the caller; this is a bounded candidate query.
type ListFilter struct {
	Types           []string
	LifecycleStates []string
	Scopes          []string
	TagsAll         []string
	Tier            int // 0 = any
	ResourceIDs     []string
	// Keyset pagination on (name_fold, id).
	AfterName string
	AfterID   string
	Limit     int
}

// ListCandidates returns resources joined with their index, ordered by (name_fold, id).
func (q Q) ListCandidates(ctx context.Context, f ListFilter) ([]Candidate, error) {
	var sb strings.Builder
	sb.WriteString(`SELECT r.id, r.resource_type, r.owner_principal_id, r.scope, r.organization_id, r.lifecycle_state, r.trust_level,
		r.current_revision_id, r.created_at, r.updated_at, r.deleted_at, r.created_by, r.updated_by,
		i.revision_id, i.name, i.name_fold, i.category, i.tags_json, i.tier, i.priority, i.content_size, v.revision_sequence, v.resource_version
		FROM resources r JOIN resource_index i ON i.resource_id = r.id JOIN resource_revisions v ON v.id = i.revision_id WHERE 1=1`)
	var args []any
	in := func(col string, vals []string) {
		if len(vals) == 0 {
			return
		}
		sb.WriteString(" AND " + col + " IN (" + placeholders(len(vals)) + ")")
		for _, v := range vals {
			args = append(args, v)
		}
	}
	in("r.resource_type", f.Types)
	in("r.lifecycle_state", f.LifecycleStates)
	in("r.scope", f.Scopes)
	in("r.id", f.ResourceIDs)
	if f.Tier != 0 {
		sb.WriteString(" AND i.tier = ?")
		args = append(args, f.Tier)
	}
	for _, tag := range f.TagsAll {
		sb.WriteString(" AND EXISTS (SELECT 1 FROM json_each(i.tags_json) WHERE value = ?)")
		args = append(args, tag)
	}
	if f.AfterName != "" || f.AfterID != "" {
		sb.WriteString(" AND (i.name_fold, r.id) > (?, ?)")
		args = append(args, f.AfterName, f.AfterID)
	}
	sb.WriteString(" ORDER BY i.name_fold, r.id")
	if f.Limit > 0 {
		sb.WriteString(" LIMIT ?")
		args = append(args, f.Limit)
	}
	rows, err := q.q.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, classify(err, "resources cannot be listed")
	}
	defer rows.Close()
	var out []Candidate
	for rows.Next() {
		var r Resource
		var e IndexEntry
		var tags string
		if err := rows.Scan(&r.ID, &r.Type, &r.OwnerPrincipalID, &r.Scope, &r.OrganizationID, &r.LifecycleState, &r.TrustLevel,
			&r.CurrentRevisionID, &r.CreatedAt, &r.UpdatedAt, &r.DeletedAt, &r.CreatedBy, &r.UpdatedBy,
			&e.RevisionID, &e.Name, &e.NameFold, &e.Category, &tags, &e.Tier, &e.Priority, &e.ContentSize, &e.RevisionSequence, &e.ResourceVersion); err != nil {
			return nil, classify(err, "resources cannot be listed")
		}
		e.ResourceID = r.ID
		_ = json.Unmarshal([]byte(tags), &e.Tags)
		out = append(out, Candidate{Resource: &r, Index: &e})
	}
	return out, rows.Err()
}

// ResourcesMatchingTerms returns resource IDs whose index contains any term,
// with the set of matched terms per resource.
func (q Q) ResourcesMatchingTerms(ctx context.Context, terms []string) (map[string][]string, error) {
	out := map[string][]string{}
	if len(terms) == 0 {
		return out, nil
	}
	for start := 0; start < len(terms); start += 500 {
		chunk := terms[start:min(start+500, len(terms))]
		args := make([]any, len(chunk))
		for i, s := range chunk {
			args[i] = s
		}
		rows, err := q.q.QueryContext(ctx, "SELECT resource_id, term FROM resource_index_terms WHERE term IN ("+placeholders(len(chunk))+") ORDER BY resource_id, term", args...)
		if err != nil {
			return nil, classify(err, "term index cannot be read")
		}
		for rows.Next() {
			var id, term string
			rows.Scan(&id, &term)
			out[id] = append(out[id], term)
		}
		rows.Close()
	}
	return out, nil
}

// Dependency mirrors resource_dependencies.
type Dependency struct {
	RevisionID        string  `json:"-"`
	ResourceID        string  `json:"-"`
	TargetResourceID  string  `json:"resource_id"`
	Type              string  `json:"dependency_type"`
	VersionConstraint string  `json:"version_constraint"`
	PublisherID       *string `json:"publisher_id"`
	PinnedRevisionID  *string `json:"pinned_revision_id"`
}

// InsertDependencies records a revision's declared dependencies.
func (t *Tx) InsertDependencies(ctx context.Context, deps []Dependency) error {
	for _, d := range deps {
		_, err := t.tx.ExecContext(ctx, `INSERT INTO resource_dependencies(revision_id, resource_id, target_resource_id, dependency_type,
			version_constraint, publisher_id, pinned_revision_id, created_at) VALUES (?,?,?,?,?,?,?,?)`,
			d.RevisionID, d.ResourceID, d.TargetResourceID, d.Type, d.VersionConstraint, d.PublisherID, d.PinnedRevisionID, t.NowText())
		if err != nil {
			return classify(err, "dependency cannot be stored")
		}
	}
	return nil
}

// DependenciesOfRevision returns the dependencies declared by a revision.
func (q Q) DependenciesOfRevision(ctx context.Context, revisionID string) ([]Dependency, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT revision_id, resource_id, target_resource_id, dependency_type, version_constraint, publisher_id, pinned_revision_id
		FROM resource_dependencies WHERE revision_id = ? ORDER BY target_resource_id`, revisionID)
	if err != nil {
		return nil, classify(err, "dependencies cannot be read")
	}
	defer rows.Close()
	var out []Dependency
	for rows.Next() {
		var d Dependency
		if err := rows.Scan(&d.RevisionID, &d.ResourceID, &d.TargetResourceID, &d.Type, &d.VersionConstraint, &d.PublisherID, &d.PinnedRevisionID); err != nil {
			return nil, classify(err, "dependencies cannot be read")
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// CurrentDependents returns resources whose *current* revision depends on target.
func (q Q) CurrentDependents(ctx context.Context, targetID string) ([]string, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT DISTINCT r.id FROM resource_dependencies d JOIN resources r ON r.current_revision_id = d.revision_id
		WHERE d.target_resource_id = ? AND r.lifecycle_state NOT IN ('deleted') ORDER BY r.id`, targetID)
	if err != nil {
		return nil, classify(err, "dependents cannot be read")
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	return out, rows.Err()
}

// ReplaceCollectionMembers replaces a static collection's membership.
func (t *Tx) ReplaceCollectionMembers(ctx context.Context, collectionID string, members []string, required []bool) error {
	if _, err := t.tx.ExecContext(ctx, "DELETE FROM collection_members WHERE collection_resource_id = ?", collectionID); err != nil {
		return classify(err, "collection cannot be updated")
	}
	for i, m := range members {
		req := 0
		if i < len(required) && required[i] {
			req = 1
		}
		if _, err := t.tx.ExecContext(ctx, `INSERT INTO collection_members(collection_resource_id, member_resource_id, position, required, created_at)
			VALUES (?,?,?,?,?)`, collectionID, m, i, req, t.NowText()); err != nil {
			if IsConstraint(err) && strings.Contains(err.Error(), "cycle") {
				return errs.Wrap(errs.ResourceDependencyCycle, "collection membership would create a cycle", err)
			}
			return classify(err, "collection member cannot be stored")
		}
	}
	return nil
}

// CollectionMembers returns members in position order.
func (q Q) CollectionMembers(ctx context.Context, collectionID string) ([]string, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT member_resource_id FROM collection_members WHERE collection_resource_id = ? ORDER BY position", collectionID)
	if err != nil {
		return nil, classify(err, "collection cannot be read")
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	return out, rows.Err()
}

// BlobRecord mirrors blobs.
type BlobRecord struct {
	SHA256       string
	SizeBytes    int64
	MediaType    string
	StorageState string
	VerifiedAt   *string
}

// UpsertBlob records a durably stored blob as available.
func (t *Tx) UpsertBlob(ctx context.Context, sha string, size int64, media string) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO blobs(sha256, size_bytes, media_type, created_at, verified_at, storage_state, state_changed_at)
		VALUES (?,?,?,?,?, 'available', ?) ON CONFLICT(sha256) DO UPDATE SET storage_state = 'available', verified_at = excluded.verified_at,
		state_changed_at = excluded.state_changed_at`, sha, size, media, t.NowText(), t.NowText(), t.NowText())
	return classify(err, "blob record cannot be stored")
}

// GetBlob returns a blob record or nil.
func (q Q) GetBlob(ctx context.Context, sha string) (*BlobRecord, error) {
	var b BlobRecord
	err := q.q.QueryRowContext(ctx, "SELECT sha256, size_bytes, media_type, storage_state, verified_at FROM blobs WHERE sha256 = ?", sha).
		Scan(&b.SHA256, &b.SizeBytes, &b.MediaType, &b.StorageState, &b.VerifiedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &b, classify(err, "blob record cannot be read")
}

// SetBlobState marks a blob available/missing/corrupt/pending_delete.
func (t *Tx) SetBlobState(ctx context.Context, sha, state string) error {
	_, err := t.tx.ExecContext(ctx, "UPDATE blobs SET storage_state = ?, state_changed_at = ? WHERE sha256 = ?", state, t.NowText(), sha)
	return classify(err, "blob state cannot be updated")
}

// DeleteBlobRecord removes a pending_delete, unreferenced blob row.
func (t *Tx) DeleteBlobRecord(ctx context.Context, sha string) error {
	_, err := t.tx.ExecContext(ctx, `DELETE FROM blobs WHERE sha256 = ? AND storage_state = 'pending_delete'
		AND NOT EXISTS (SELECT 1 FROM resource_revisions WHERE content_blob_hash = blobs.sha256)
		AND NOT EXISTS (SELECT 1 FROM revision_blob_refs WHERE blob_sha256 = blobs.sha256)`, sha)
	return classify(err, "blob record cannot be removed")
}

// InsertBlobRef records an attachment reference.
func (t *Tx) InsertBlobRef(ctx context.Context, revisionID, sha, name, media string, required bool) error {
	req := 0
	if required {
		req = 1
	}
	_, err := t.tx.ExecContext(ctx, `INSERT INTO revision_blob_refs(revision_id, blob_sha256, logical_name, media_type, required, created_at)
		VALUES (?,?,?,?,?,?)`, revisionID, sha, name, media, req, t.NowText())
	return classify(err, "attachment reference cannot be stored")
}

// BlobRef is an attachment reference.
type BlobRef struct {
	SHA256      string `json:"sha256"`
	LogicalName string `json:"name"`
	MediaType   string `json:"media_type"`
	Required    bool   `json:"required"`
}

// BlobRefsOfRevision lists attachments of a revision.
func (q Q) BlobRefsOfRevision(ctx context.Context, revisionID string) ([]BlobRef, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT blob_sha256, logical_name, media_type, required FROM revision_blob_refs WHERE revision_id = ? ORDER BY logical_name", revisionID)
	if err != nil {
		return nil, classify(err, "attachments cannot be read")
	}
	defer rows.Close()
	var out []BlobRef
	for rows.Next() {
		var b BlobRef
		var req int
		rows.Scan(&b.SHA256, &b.LogicalName, &b.MediaType, &req)
		b.Required = req == 1
		out = append(out, b)
	}
	return out, rows.Err()
}

// ReferencedBlobHashes returns every blob hash referenced by any revision.
func (q Q) ReferencedBlobHashes(ctx context.Context) (map[string]bool, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT content_blob_hash FROM resource_revisions WHERE content_blob_hash IS NOT NULL
		UNION SELECT blob_sha256 FROM revision_blob_refs
		UNION SELECT source_blob FROM transfers WHERE source_blob IS NOT NULL AND status = 'open'`)
	if err != nil {
		return nil, classify(err, "blob references cannot be read")
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out[s] = true
	}
	return out, rows.Err()
}

// AllBlobRecords returns all blob rows.
func (q Q) AllBlobRecords(ctx context.Context) ([]BlobRecord, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT sha256, size_bytes, media_type, storage_state, verified_at FROM blobs ORDER BY sha256")
	if err != nil {
		return nil, classify(err, "blob records cannot be read")
	}
	defer rows.Close()
	var out []BlobRecord
	for rows.Next() {
		var b BlobRecord
		rows.Scan(&b.SHA256, &b.SizeBytes, &b.MediaType, &b.StorageState, &b.VerifiedAt)
		out = append(out, b)
	}
	return out, rows.Err()
}
