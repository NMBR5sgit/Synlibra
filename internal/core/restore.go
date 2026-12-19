package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// protectedStateFile holds the highest policy sequence ever committed,
// outside the database, so a restore can never silently erase its own
// anti-rollback history (DB spec A12).
const protectedStateFile = "protected-state.json"

// Restore performs a verified restore (DB spec A12 steps 1-9, ARCH 23):
// the backup is verified, the current data directory is preserved for
// diagnosis, the backup is staged into the data directory and validated
// (recovery-validation mode), and the result is reported. Every failure
// before staging leaves the data directory untouched. A failure after the
// switch leaves the restored directory in place with its integrity report as
// the named recovery state; Core never silently reopens a partially restored
// database (CORE API A15).
type RestoreOptions struct {
	// Dir is the backup directory produced by Instance.Backup.
	Dir string
	// Confirm is the data directory to restore into. It must already exist and
	// hold a recognizable Core data directory: a restore never silently
	// creates a replacement database.
	Confirm string
	// Preserve names the preserved copy (default: <Confirm>-failed-<created>).
	Preserve string
	// Audit receives the recovery event (nil: no audit).
	Audit func(event string, d map[string]any)
}

// RestoreResult reports what happened.
type RestoreResult struct {
	Backup             *BackupManifest
	PreservedDir       string
	RestoredSeq        int64
	PreviousSeq        int64
	PolicyRollback     bool
	ValidationState    string
	ValidationProblems int
}

// Restore verifies and stages a backup into the data directory.
func Restore(ctx context.Context, o RestoreOptions) (*RestoreResult, error) {
	if o.Dir == "" || o.Confirm == "" {
		return nil, errs.New(errs.APIInvalidRequest, "A restore needs a backup directory and a data directory.")
	}
	if _, err := os.Stat(filepath.Join(o.Confirm, "core.db")); err != nil {
		return nil, errs.New(errs.DBNotInitialized, "The data directory holds no Core database; refusing to restore into it.")
	}
	// Step 3-4: verify the backup before anything is moved.
	m, err := VerifyBackup(ctx, o.Dir)
	if err != nil {
		return nil, err
	}
	// The previously known sequence comes from the protected anti-rollback
	// value outside the database, so a damaged database cannot rewrite history.
	prevSeq, err := protectedPolicySequence(o.Confirm)
	if err != nil {
		return nil, err
	}
	res := &RestoreResult{Backup: m, PreviousSeq: prevSeq}
	preserve := o.Preserve
	if preserve == "" {
		stamp := strings.NewReplacer(":", "", "-", "").Replace(m.CreatedAt)
		preserve = fmt.Sprintf("%s-failed-%s", o.Confirm, stamp)
	}
	if _, err := os.Stat(preserve); err == nil {
		if err := os.RemoveAll(preserve); err != nil {
			return nil, errs.Wrap(errs.DBBackupFailed, "A previous preserved copy cannot be removed.", err)
		}
	}
	// Step 2: preserve the failed directory for diagnosis.
	if err := os.Rename(o.Confirm, preserve); err != nil {
		return nil, errs.Wrap(errs.DBBackupFailed, "The current data directory cannot be preserved for diagnosis.", err)
	}
	res.PreservedDir = preserve
	// Steps 4-7: stage, validate (recovery-validation mode, step 8).
	verr := stageRestore(ctx, o.Dir, o.Confirm)
	if err := RecordProtectedSequence(o.Confirm, prevSeq); err != nil && verr == nil {
		verr = err
	}
	if verr != nil {
		// The switch already happened: the restored directory stays, and its
		// integrity report is the named recovery state.
		res.ValidationState, res.ValidationProblems = storage.HealthRecoveryRequired, 1
		if o.Audit != nil {
			o.Audit("restore.failed", map[string]any{"restored_sequence": m.PolicySequence, "previous_sequence": prevSeq,
				"preserved": preserve, "error_code": string(errs.CodeOf(verr))})
		}
		return res, verr
	}
	// The switch succeeded and validation passed.
	res.RestoredSeq = m.PolicySequence
	// A restore must not silently roll back organizational policy (DB A12).
	res.PolicyRollback = prevSeq > m.PolicySequence
	res.ValidationState = storage.HealthOK
	if o.Audit != nil {
		event := "restore.completed"
		if res.PolicyRollback {
			event = "restore.completed_rollback"
		}
		o.Audit(event, map[string]any{"restored_sequence": m.PolicySequence, "previous_sequence": prevSeq,
			"policy_rollback": res.PolicyRollback, "preserved": preserve, "backup_created_at": m.CreatedAt})
	}
	return res, nil
}

// stageRestore copies the verified backup into the data directory and opens
// it once to confirm it migrates cleanly and passes SQLite integrity and
// identity checks. The data directory holds no lock at this point, so no Core
// process can be using it.
func stageRestore(ctx context.Context, src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return errs.Wrap(errs.DBRestoreFailed, "The data directory cannot be recreated.", err)
	}
	if err := copyDir(filepath.Join(src, "blobs"), filepath.Join(dst, "blobs")); err != nil {
		return errs.Wrap(errs.DBRestoreFailed, "The backup blobs cannot be staged.", err)
	}
	if err := copyFile(filepath.Join(src, "core.db"), filepath.Join(dst, "core.db")); err != nil {
		return errs.Wrap(errs.DBRestoreFailed, "The backup database cannot be staged.", err)
	}
	open, err := storage.Open(ctx, filepath.Join(dst, "core.db"), storage.Options{Create: false, BusyTimeout: 30 * time.Second})
	if err != nil {
		return errs.Wrap(errs.DBRestoreFailed, "The restored database cannot be opened.", err)
	}
	defer open.Close()
	if err := open.CheckIntegrityOnly(ctx); err != nil {
		return errs.Wrap(errs.DBRestoreFailed, "The restored database failed its integrity check.", err)
	}
	// Step 5: machine identity must be present and consistent.
	if _, found, err := loadIdentity(ctx, open); err != nil || !found {
		return errs.Wrap(errs.DBRestoreFailed, "The restored database holds no machine identity.", err)
	}
	return nil
}

// StageBackupAsDataDir stages a verified backup into a new directory and
// validates it without switching anything (a dry run).
func StageBackupAsDataDir(ctx context.Context, src, dst string) error {
	if _, err := os.Stat(dst); err == nil {
		return errs.New(errs.DBBackupFailed, "The restore stage destination already exists.")
	}
	if _, err := VerifyBackup(ctx, src); err != nil {
		return err
	}
	return stageRestore(ctx, src, dst)
}

// protectedPolicySequence reads the highest policy sequence ever committed.
func protectedPolicySequence(dataDir string) (int64, error) {
	b, err := os.ReadFile(filepath.Join(dataDir, protectedStateFile))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, errs.Wrap(errs.DBIOFailure, "The protected policy state cannot be read.", err)
	}
	var v struct {
		AntiRollback int64 `json:"anti_rollback_sequence"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return 0, errs.New(errs.DBIntegrityFailure, "The protected policy state is damaged.")
	}
	return v.AntiRollback, nil
}

// RecordProtectedSequence advances the protected anti-rollback value. It is
// called whenever a policy sequence is committed, so the value always lives
// outside the database and survives any restore.
func RecordProtectedSequence(dataDir string, seq int64) error {
	cur, err := protectedPolicySequence(dataDir)
	if err != nil {
		return err
	}
	if seq <= cur {
		return nil
	}
	b := []byte(fmt.Sprintf("{\"anti_rollback_sequence\":%d,\"updated_at\":%q}\n", seq, clock.Format(time.Now())))
	tmp := filepath.Join(dataDir, protectedStateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return errs.Wrap(errs.DBIOFailure, "The protected policy state cannot be written.", err)
	}
	return os.Rename(tmp, filepath.Join(dataDir, protectedStateFile))
}

func copyFile(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	tmp := dst + ".restore-tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := out.ReadFrom(f); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func copyDir(src, dst string) error {
	return filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if fi.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if strings.HasSuffix(fi.Name(), ".restore-tmp") || filepath.Ext(fi.Name()) == ".tmp" {
			return nil // abandoned temp blob files are not part of a backup
		}
		return copyFile(p, target)
	})
}
