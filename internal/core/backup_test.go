package core

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// writeBlobNote stores a blob-backed active note with its audit event and
// change record in one transaction (the pattern every mutation follows).
func writeBlobNote(ctx context.Context, inst *Instance, content []byte) error {
	sha, err := inst.Blobs.PutBytes(content)
	if err != nil {
		return err
	}
	owner := inst.Identity.OwnerPrincipalID
	return inst.DB.WithTx(ctx, func(tx *storage.Tx) error {
		if err := tx.UpsertBlob(ctx, sha, int64(len(content)), "text/plain"); err != nil {
			return err
		}
		rid, rev := ids.New(), ids.New()
		if err := tx.InsertResource(ctx, &storage.Resource{ID: rid, Type: "note", OwnerPrincipalID: owner, Scope: "personal",
			LifecycleState: "draft", TrustLevel: "locally_trusted", CreatedBy: owner, UpdatedBy: owner}); err != nil {
			return err
		}
		if err := tx.InsertRevision(ctx, &storage.Revision{ID: rev, ResourceID: rid, Sequence: 1, SchemaVersion: "1.0.0", ResourceVersion: "1.0.0",
			ContentFormat: "text", ContentBlobHash: &sha, ContentHash: sha, ContentSize: int64(len(content)), RetrievalJSON: `{"tier":2}`,
			CreatedBy: owner, ChangeReason: "test", ValidationStatus: "valid"}); err != nil {
			return err
		}
		if err := tx.SetCurrentRevision(ctx, rid, rev, nil, owner); err != nil {
			return err
		}
		if err := tx.SetLifecycleState(ctx, rid, "active", nil, owner); err != nil {
			return err
		}
		tt := "resource"
		if err := tx.AppendAudit(ctx, &storage.AuditEvent{ActorPrincipalID: &owner, EventType: "resource.created", TargetType: &tt, TargetID: &rid, Result: "success"}); err != nil {
			return err
		}
		_, err := tx.AppendChange(ctx, "resource", rid, "created", 1, nil)
		return err
	})
}

func TestBackupRoundTripAndTamper(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	for i := 0; i < 3; i++ {
		if err := writeBlobNote(ctx, inst, []byte{byte('a' + i), 'x'}); err != nil {
			t.Fatal(err)
		}
	}
	dest := filepath.Join(t.TempDir(), "bk")
	m, err := inst.Backup(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	if m.BlobCount != 3 || m.InstanceID != inst.Identity.InstanceID {
		t.Fatalf("%+v", m)
	}
	if _, err := inst.Backup(ctx, dest); errs.CodeOf(err) != errs.DBBackupFailed {
		t.Fatal("existing destination overwritten")
	}
	if _, err := VerifyBackup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	// Corrupt one blob in the backup: verification must fail.
	files, _ := filepath.Glob(filepath.Join(dest, "blobs", "sha256", "*", "*", "*"))
	os.WriteFile(files[0], []byte("zz"), 0o600)
	if _, err := VerifyBackup(ctx, dest); errs.CodeOf(err) != errs.DBBackupFailed {
		t.Fatalf("corrupt backup accepted: %v", err)
	}
}

const crashEnv = "SYNLIBRA_CRASH_HELPER_DIR"

// TestCrashHelper is the child process for TestCrashDuringWrites. It writes
// continuously until killed.
func TestCrashHelper(t *testing.T) {
	dir := os.Getenv(crashEnv)
	if dir == "" {
		t.Skip("helper process only")
	}
	ctx := context.Background()
	cfg := testConfig(t)
	cfg.DataDir = dir
	inst, err := Open(ctx, cfg, OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "helper.ready"), nil, 0o600)
	for i := 0; ; i++ {
		if err := writeBlobNote(ctx, inst, []byte(ids.New())); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCrashDuringWrites kills a writer process mid-stream and verifies that
// the database and blob store are consistent: every committed resource has
// its audit event and change record, and integrity checks pass.
func TestCrashDuringWrites(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	ctx := context.Background()
	cfg := testConfig(t)
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	inst.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrashHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), crashEnv+"="+cfg.DataDir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(cfg.DataDir, "helper.ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			t.Fatal("helper did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(600 * time.Millisecond)
	cmd.Process.Kill()
	cmd.Wait()

	inst, err = Open(ctx, cfg, OpenOptions{})
	if err != nil {
		t.Fatalf("reopen after crash: %v", err)
	}
	defer inst.Close()
	if inst.Health.State != storage.HealthOK {
		t.Fatalf("unhealthy after crash: %+v", inst.Health)
	}
	cands, err := inst.DB.Read().ListCandidates(ctx, storage.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	_ = cands // index rows are not written by this helper; count via audit/change
	evs, _ := inst.DB.Read().AuditEvents(ctx, storage.AuditFilter{EventTypes: []string{"resource.created"}, Limit: 1000})
	changes, _, _ := inst.DB.Read().ChangesSince(ctx, 0, 1000)
	if len(evs) == 0 {
		t.Fatal("helper committed nothing; test is vacuous")
	}
	if len(evs) != len(changes) {
		t.Fatalf("audit events %d != change records %d (non-atomic commit)", len(evs), len(changes))
	}
	for _, e := range evs {
		r, err := inst.DB.Read().GetResource(ctx, *e.TargetID)
		if err != nil || r == nil || r.LifecycleState != "active" || r.CurrentRevisionID == nil {
			t.Fatalf("audited resource missing or incomplete: %v %+v", err, r)
		}
	}
	rep, err := inst.DB.CheckIntegrity(ctx, inst.Blobs, storage.CheckOptions{VerifyBlobHashes: true, RequiredSettings: RequiredSettings})
	if err != nil || rep.State != storage.HealthOK {
		t.Fatalf("full integrity after crash: %+v %v", rep, err)
	}
	t.Logf("committed %d transactions before kill; %d orphan blob files (written before a commit that never happened)", len(evs), len(rep.OrphanBlobFiles))
}
