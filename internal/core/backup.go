package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
)

// BackupManifest describes a backup directory (DB spec §12).
type BackupManifest struct {
	FormatVersion  int    `json:"format_version"`
	InstanceID     string `json:"instance_id"`
	MachineID      string `json:"machine_id"`
	SchemaVersion  int    `json:"schema_version"`
	CreatedAt      string `json:"created_at"`
	DatabaseSHA256 string `json:"database_sha256"`
	BlobCount      int    `json:"blob_count"`
	PolicySequence int64  `json:"policy_sequence"`
}

const backupManifestName = "backup.json"

// Backup writes a consistent backup into dest, which must not exist. The DB
// snapshot is taken first (VACUUM INTO, WAL-consistent); blobs are copied
// from the list recorded in that snapshot, so the pair is consistent.
func (i *Instance) Backup(ctx context.Context, dest string) (*BackupManifest, error) {
	if _, err := os.Stat(dest); err == nil {
		return nil, errs.New(errs.DBBackupFailed, "backup destination already exists")
	}
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return nil, errs.Wrap(errs.DBBackupFailed, "backup destination cannot be created", err)
	}
	dbFile := filepath.Join(dest, "core.db")
	if err := i.DB.VacuumInto(ctx, dbFile); err != nil {
		return nil, err
	}
	m := &BackupManifest{FormatVersion: 1, InstanceID: i.Identity.InstanceID, MachineID: i.Identity.MachineID, CreatedAt: i.DB.Clock().Now().UTC().Format("2006-01-02T15:04:05.000Z")}
	var records []storage.BlobRecord
	err := storage.InspectReadOnly(ctx, dbFile, func(q storage.Q) error {
		var err error
		if records, err = q.AllBlobRecords(ctx); err != nil {
			return err
		}
		ps, err := q.GetPolicyState(ctx)
		if err != nil {
			return err
		}
		m.PolicySequence = ps.ActiveSequence
		return nil
	})
	if err != nil {
		return nil, errs.Wrap(errs.DBBackupFailed, "backup snapshot failed verification", err)
	}
	if m.SchemaVersion, err = i.DB.SchemaVersion(ctx); err != nil {
		return nil, err
	}
	dstStore, err := blobs.Open(filepath.Join(dest, "blobs"))
	if err != nil {
		return nil, err
	}
	for _, b := range records {
		if b.StorageState != "available" {
			continue // missing/corrupt are recorded as such in the snapshot
		}
		f, err := i.Blobs.OpenBlob(b.SHA256)
		if err != nil {
			return nil, errs.Wrap(errs.DBBackupFailed, "a referenced blob cannot be read", err)
		}
		_, _, err = dstStore.Put(f, b.SHA256, b.SizeBytes, 0)
		f.Close()
		if err != nil {
			return nil, errs.Wrap(errs.DBBackupFailed, "a blob failed verification during backup", err)
		}
		m.BlobCount++
	}
	if m.DatabaseSHA256, err = fileSHA256(dbFile); err != nil {
		return nil, errs.Wrap(errs.DBBackupFailed, "backup database cannot be hashed", err)
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(dest, backupManifestName), b, 0o600); err != nil {
		return nil, errs.Wrap(errs.DBBackupFailed, "backup manifest cannot be written", err)
	}
	if _, err := VerifyBackup(ctx, dest); err != nil {
		return nil, err
	}
	return m, nil
}

// VerifyBackup checks a backup directory without modifying it: database opens,
// integrity + FK checks pass, required singletons exist, policy state is
// consistent, and every available blob exists with a matching hash.
func VerifyBackup(ctx context.Context, dir string) (*BackupManifest, error) {
	fail := func(msg string, err error) error { return errs.Wrap(errs.DBBackupFailed, msg, err) }
	raw, err := os.ReadFile(filepath.Join(dir, backupManifestName))
	if err != nil {
		return nil, fail("backup manifest missing", err)
	}
	var m BackupManifest
	if err := json.Unmarshal(raw, &m); err != nil || m.FormatVersion != 1 {
		return nil, fail("backup manifest invalid", err)
	}
	dbFile := filepath.Join(dir, "core.db")
	if h, err := fileSHA256(dbFile); err != nil || h != m.DatabaseSHA256 {
		return nil, fail("backup database hash mismatch", err)
	}
	store, err := blobs.Open(filepath.Join(dir, "blobs"))
	if err != nil {
		return nil, err
	}
	err = storage.InspectReadOnly(ctx, dbFile, func(q storage.Q) error {
		for _, k := range RequiredSettings {
			var v any
			if ok, err := q.GetSetting(ctx, k, &v); err != nil || !ok {
				return errs.Newf(errs.DBBackupFailed, "required setting %s missing in backup", k)
			}
		}
		ps, err := q.GetPolicyState(ctx)
		if err != nil {
			return err
		}
		if ps.ActiveSequence != m.PolicySequence {
			return errs.New(errs.DBBackupFailed, "backup policy sequence inconsistent with manifest")
		}
		recs, err := q.AllBlobRecords(ctx)
		if err != nil {
			return err
		}
		n := 0
		for _, b := range recs {
			if b.StorageState != "available" {
				continue
			}
			if err := store.Verify(b.SHA256); err != nil {
				return errs.Wrap(errs.DBBackupFailed, "backup blob missing or corrupt", err)
			}
			n++
		}
		if n != m.BlobCount {
			return errs.New(errs.DBBackupFailed, "backup blob count mismatch")
		}
		if bad, err := q.VerifyAuditChain(ctx); err != nil || bad != 0 {
			return errs.New(errs.DBBackupFailed, "backup audit chain invalid")
		}
		return nil
	})
	if err != nil {
		if errs.CodeOf(err) == errs.DBBackupFailed {
			return nil, err
		}
		return nil, fail("backup database failed verification", err)
	}
	return &m, nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
