package storage

import (
	"context"
	"os"
	"sort"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
)

// MinGCGrace protects in-flight work: content transfers live 15 minutes and
// an import stages blobs before its transaction commits, so nothing younger
// than this is ever collected (R-16, R-18).
const MinGCGrace = 30 * time.Minute

// GCReport describes one collection run.
type GCReport struct {
	// Marked blobs had no remaining reference and were marked pending_delete.
	Marked []string `json:"marked_pending_delete"`
	// Removed blobs had their file and record deleted.
	Removed []string `json:"removed_blobs"`
	// OrphanFilesRemoved are files without any blob record.
	OrphanFilesRemoved []string `json:"orphan_files_removed"`
	// Restored blobs were pending_delete but became referenced again.
	Restored []string `json:"restored"`
	DryRun   bool     `json:"dry_run"`
}

type gcRow struct {
	sha, state, changed string
	referenced          bool
}

func (q Q) gcRows(ctx context.Context) ([]gcRow, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT sha256, storage_state, state_changed_at,
		(EXISTS (SELECT 1 FROM resource_revisions WHERE content_blob_hash = blobs.sha256)
		 OR EXISTS (SELECT 1 FROM revision_blob_refs WHERE blob_sha256 = blobs.sha256)) FROM blobs ORDER BY sha256`)
	if err != nil {
		return nil, classify(err, "blob records cannot be read")
	}
	defer rows.Close()
	var out []gcRow
	for rows.Next() {
		var r gcRow
		if err := rows.Scan(&r.sha, &r.state, &r.changed, &r.referenced); err != nil {
			return nil, classify(err, "blob records cannot be read")
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CollectBlobs reclaims unreferenced blob content (R-16 gap). It is safe by
// construction:
//
//   - an unreferenced blob is first marked pending_delete (in a transaction);
//     it is removed only on a later run, after it has stayed unreferenced for
//     the grace period, so a concurrent import can still re-reference it (the
//     upsert in the import transaction resets it to available);
//   - the file is removed before the record, and the record deletion itself
//     re-checks that nothing references the blob;
//   - files without a record are removed only when older than the grace
//     period, because an import writes the file before its transaction;
//   - referenced content is never touched, in any state.
//
// With dryRun nothing changes. grace is clamped to MinGCGrace.
func (d *DB) CollectBlobs(ctx context.Context, store *blobs.Store, grace time.Duration, dryRun bool) (*GCReport, error) {
	if grace < MinGCGrace {
		grace = MinGCGrace
	}
	rep := &GCReport{Marked: []string{}, Removed: []string{}, OrphanFilesRemoved: []string{}, Restored: []string{}, DryRun: dryRun}
	cutoff := d.clock.Now().Add(-grace)
	rows, err := d.Read().gcRows(ctx)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	var mark, restore, remove []string
	for _, r := range rows {
		known[r.sha] = true
		changed, err := clock.Parse(r.changed)
		old := err == nil && !changed.After(cutoff)
		switch {
		case r.referenced && r.state == "pending_delete":
			restore = append(restore, r.sha)
		case r.referenced:
		case r.state == "pending_delete" && old:
			remove = append(remove, r.sha)
		case r.state != "pending_delete" && old:
			mark = append(mark, r.sha)
		}
	}
	files, err := store.List()
	if err != nil {
		return nil, errs.Wrap(errs.DBIOFailure, "blob store cannot be listed", err)
	}
	var orphans []string
	for _, f := range files {
		if known[f] {
			continue
		}
		p, err := store.Path(f)
		if err != nil {
			continue
		}
		if fi, err := os.Stat(p); err == nil && !fi.ModTime().After(cutoff) {
			orphans = append(orphans, f)
		}
	}
	sort.Strings(orphans)
	rep.Marked, rep.Restored = append(rep.Marked, mark...), append(rep.Restored, restore...)
	if dryRun {
		rep.Removed, rep.OrphanFilesRemoved = append(rep.Removed, remove...), append(rep.OrphanFilesRemoved, orphans...)
		return rep, nil
	}
	if len(mark)+len(restore) > 0 {
		if err := d.WithTx(ctx, func(tx *Tx) error {
			for _, s := range mark {
				if err := tx.SetBlobState(ctx, s, "pending_delete"); err != nil {
					return err
				}
			}
			for _, s := range restore {
				if err := tx.SetBlobState(ctx, s, "available"); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	for _, s := range remove {
		// Re-check inside the deleting transaction: only an unreferenced,
		// pending_delete record is removed, and only then is the file.
		var deleted bool
		if err := d.WithTx(ctx, func(tx *Tx) error {
			if err := tx.DeleteBlobRecord(ctx, s); err != nil {
				return err
			}
			b, err := tx.Q.GetBlob(ctx, s)
			deleted = err == nil && b == nil
			return err
		}); err != nil {
			return nil, err
		}
		if deleted {
			if err := store.Remove(s); err != nil {
				return nil, err
			}
			rep.Removed = append(rep.Removed, s)
		}
	}
	for _, f := range orphans {
		if err := store.Remove(f); err != nil {
			return nil, err
		}
		rep.OrphanFilesRemoved = append(rep.OrphanFilesRemoved, f)
	}
	return rep, nil
}
