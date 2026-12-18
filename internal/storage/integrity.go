package storage

import (
	"context"
	"sort"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
)

// Health states (DB spec §13: a failure must produce a named state).
const (
	HealthOK               = "healthy"
	HealthDegraded         = "degraded"
	HealthRecoveryRequired = "recovery_required"
)

// Problem is one integrity finding. Code is a registered error code; Subject
// is an identifier (never content).
type Problem struct {
	Check    string `json:"check"`
	Code     string `json:"code"`
	Subject  string `json:"subject,omitempty"`
	Severity string `json:"severity"` // degraded | recovery_required
}

// IntegrityReport is the result of startup/maintenance checks.
type IntegrityReport struct {
	State            string    `json:"state"`
	CheckedAt        string    `json:"checked_at"`
	Problems         []Problem `json:"problems"`
	BlobsChecked     int       `json:"blobs_checked"`
	BlobsVerified    int       `json:"blobs_verified"`
	OrphanBlobFiles  []string  `json:"orphan_blob_files"`
	AbandonedTemp    int       `json:"abandoned_temp_files"`
	AuditFirstBadSeq int64     `json:"audit_first_bad_sequence"`
}

func (r *IntegrityReport) add(check string, code errs.Code, subject, severity string) {
	r.Problems = append(r.Problems, Problem{Check: check, Code: string(code), Subject: subject, Severity: severity})
	switch {
	case severity == HealthRecoveryRequired:
		r.State = HealthRecoveryRequired
	case r.State == HealthOK:
		r.State = HealthDegraded
	}
}

// CheckOptions control CheckIntegrity.
type CheckOptions struct {
	// VerifyBlobHashes re-hashes every available blob (maintenance); startup
	// only checks presence and size.
	VerifyBlobHashes bool
	// TempAge removes abandoned temp blob files older than this (0 = keep).
	TempAge time.Duration
	// Repair records missing/corrupt blob states and an integrity audit event.
	Repair bool
	// RequiredSettings must exist in core_settings.
	RequiredSettings []string
}

// CheckIntegrity runs the DB spec §10 recovery scan and §13 startup checks.
func (d *DB) CheckIntegrity(ctx context.Context, store *blobs.Store, o CheckOptions) (*IntegrityReport, error) {
	rep := &IntegrityReport{State: HealthOK, CheckedAt: d.clock.Now().UTC().Format("2006-01-02T15:04:05.000Z"), Problems: []Problem{}, OrphanBlobFiles: []string{}}
	if err := integrityOn(ctx, d.w); err != nil {
		if errs.CodeOf(err) != errs.DBForeignKeyFailure {
			// Physical corruption: further queries are unreliable.
			rep.add("sqlite_integrity", errs.CodeOf(err), "", HealthRecoveryRequired)
			return rep, nil
		}
		// Logical FK violations: report and keep checking so the report is complete.
		rep.add("foreign_keys", errs.DBForeignKeyFailure, "", HealthRecoveryRequired)
	}
	q := d.Read()
	for _, k := range o.RequiredSettings {
		var v any
		if ok, err := q.GetSetting(ctx, k, &v); err != nil {
			return nil, err
		} else if !ok {
			rep.add("singleton", errs.SystemRecoveryRequired, k, HealthRecoveryRequired)
		}
	}
	var n int
	if err := d.r.QueryRowContext(ctx, "SELECT count(*) FROM policy_state WHERE singleton_id = 1").Scan(&n); err != nil {
		return nil, classify(err, "policy state cannot be read")
	}
	if n != 1 && len(o.RequiredSettings) > 0 {
		rep.add("singleton", errs.SystemRecoveryRequired, "policy_state", HealthRecoveryRequired)
	}
	// Current revisions belong to their resource; active resources have a valid one.
	ids, err := d.queryStrings(ctx, `SELECT r.id FROM resources r LEFT JOIN resource_revisions v ON v.id = r.current_revision_id
		WHERE (r.current_revision_id IS NOT NULL AND (v.id IS NULL OR v.resource_id <> r.id))
		   OR (r.lifecycle_state = 'active' AND (r.current_revision_id IS NULL OR v.validation_status <> 'valid'))`)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		rep.add("current_revision", errs.DBIntegrityFailure, id, HealthDegraded)
	}
	// Active policy references a verified/active bundle.
	ids, err = d.queryStrings(ctx, `SELECT ps.active_bundle_id FROM policy_state ps LEFT JOIN policy_bundles b ON b.id = ps.active_bundle_id
		WHERE ps.active_bundle_id IS NOT NULL AND (b.id IS NULL OR b.status NOT IN ('verified','active') OR b.policy_sequence <> ps.active_sequence)`)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		rep.add("policy_state", errs.PolicyRollbackRejected, id, HealthRecoveryRequired)
	}
	// Trust anchors structurally valid (beyond CHECK constraints).
	ids, err = d.queryStrings(ctx, `SELECT id FROM trust_anchors WHERE valid_until IS NOT NULL AND valid_until < valid_from`)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		rep.add("trust_anchor", errs.DBIntegrityFailure, id, HealthDegraded)
	}
	// Audit sequence and chain.
	bad, err := q.VerifyAuditChain(ctx)
	if err != nil {
		return nil, err
	}
	rep.AuditFirstBadSeq = bad
	if bad != 0 {
		rep.add("audit_chain", errs.DBIntegrityFailure, "", HealthDegraded)
	}
	if store != nil {
		if err := d.checkBlobs(ctx, store, o, rep); err != nil {
			return nil, err
		}
	}
	return rep, nil
}

func (d *DB) queryStrings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := d.r.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, classify(err, "integrity query failed")
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, classify(err, "integrity query failed")
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) checkBlobs(ctx context.Context, store *blobs.Store, o CheckOptions, rep *IntegrityReport) error {
	q := d.Read()
	records, err := q.AllBlobRecords(ctx)
	if err != nil {
		return err
	}
	referenced, err := q.ReferencedBlobHashes(ctx)
	if err != nil {
		return err
	}
	known := map[string]bool{}
	type change struct{ sha, state string }
	var changes []change
	for _, b := range records {
		known[b.SHA256] = true
		if b.StorageState == "pending_delete" {
			continue
		}
		rep.BlobsChecked++
		state := "available"
		if !store.Exists(b.SHA256) {
			state = "missing"
		} else if o.VerifyBlobHashes {
			rep.BlobsVerified++
			if err := store.Verify(b.SHA256); err != nil {
				state = "corrupt"
				if errs.CodeOf(err) == errs.BlobMissing {
					state = "missing"
				}
			}
		} else if size, ok := store.Size(b.SHA256); !ok || size != b.SizeBytes {
			state = "corrupt"
		}
		if state != "available" && referenced[b.SHA256] {
			// Referenced content unavailable: integrity incident (§10).
			code := errs.BlobMissing
			if state == "corrupt" {
				code = errs.BlobCorrupt
			}
			rep.add("blob", code, b.SHA256, HealthDegraded)
		}
		if state != b.StorageState {
			changes = append(changes, change{b.SHA256, state})
		}
	}
	files, err := store.List()
	if err != nil {
		return errs.Wrap(errs.DBIOFailure, "blob store cannot be listed", err)
	}
	for _, f := range files {
		if !known[f] {
			rep.OrphanBlobFiles = append(rep.OrphanBlobFiles, f)
		}
	}
	sort.Strings(rep.OrphanBlobFiles)
	if o.TempAge > 0 {
		rep.AbandonedTemp, _ = store.CleanTemp(o.TempAge)
	}
	if o.Repair && len(changes) > 0 {
		return d.WithTx(ctx, func(tx *Tx) error {
			hashes := make([]any, 0, len(changes))
			for _, c := range changes {
				if err := tx.SetBlobState(ctx, c.sha, c.state); err != nil {
					return err
				}
				hashes = append(hashes, map[string]any{"sha256": c.sha, "state": c.state})
			}
			target := "blob_store"
			return tx.AppendAudit(ctx, &AuditEvent{EventType: "integrity.blob_state_changed", TargetType: &target,
				Result: "informational", Details: map[string]any{"blobs": hashes}})
		})
	}
	return nil
}
