package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

func TestRestoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := testConfig(t)
	cfg.DataDir = filepath.Join(root, "data")
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeBlobNote(ctx, inst, []byte("restore-me")); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "bk")
	if _, err := inst.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	if err := RecordProtectedSequence(cfg.DataDir, 0); err != nil {
		t.Fatal(err)
	}
	if err := inst.Close(); err != nil {
		t.Fatal(err)
	}
	var events []string
	var audit []map[string]any
	res, err := Restore(ctx, RestoreOptions{Dir: dest, Confirm: cfg.DataDir,
		Audit: func(ev string, d map[string]any) { events = append(events, ev); audit = append(audit, d) }})
	if err != nil {
		t.Fatal(err)
	}
	if res.PolicyRollback || res.ValidationState != storage.HealthOK || res.PreservedDir == "" || len(events) != 1 || events[0] != "restore.completed" {
		t.Fatalf("%+v %v", res, events)
	}
	// The preserved copy is still there for diagnosis; the restored directory
	// opens and holds the data.
	if _, err := os.Stat(res.PreservedDir); err != nil {
		t.Fatalf("preserved copy missing: %v", err)
	}
	inst2, err := Open(ctx, cfg, OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer inst2.Close()
	if inst2.Identity.InstanceID != inst.Identity.InstanceID || inst2.Identity.MachineID != inst.Identity.MachineID {
		t.Fatalf("identity changed: %+v", inst2.Identity)
	}
	if inst2.Health.State != storage.HealthOK {
		t.Fatalf("restored state: %+v", inst2.Health)
	}
}

func TestRestoreRollbackFlagged(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := testConfig(t)
	cfg.DataDir = filepath.Join(root, "data")
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "bk")
	if _, err := inst.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	if err := RecordProtectedSequence(cfg.DataDir, 7); err != nil {
		t.Fatal(err)
	}
	if err := inst.Close(); err != nil {
		t.Fatal(err)
	}
	var events []string
	res, err := Restore(ctx, RestoreOptions{Dir: dest, Confirm: cfg.DataDir, Audit: func(ev string, _ map[string]any) { events = append(events, ev) }})
	if err != nil {
		t.Fatal(err)
	}
	if !res.PolicyRollback || res.PreviousSeq != 7 || len(events) != 1 || events[0] != "restore.completed_rollback" {
		t.Fatalf("%+v %v", res, events)
	}
}

func TestRestoreRefusals(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := testConfig(t)
	cfg.DataDir = filepath.Join(root, "data")
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "bk")
	if _, err := inst.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	if err := inst.Close(); err != nil {
		t.Fatal(err)
	}
	// A data directory that holds no Core database: never a silent replacement.
	empty := filepath.Join(root, "empty")
	if _, err := Restore(ctx, RestoreOptions{Dir: dest, Confirm: empty}); errs.CodeOf(err) != errs.DBNotInitialized {
		t.Fatalf("empty dir: %v", err)
	}
	if _, err := os.Stat(empty); err == nil {
		t.Fatal("a refused restore created a directory")
	}
	if _, err := Restore(ctx, RestoreOptions{Dir: filepath.Join(root, "nope"), Confirm: cfg.DataDir}); errs.CodeOf(err) == errs.APIInvalidRequest && errs.CodeOf(err) != errs.DBIOFailure {
		t.Fatalf("missing backup: %v", err)
	}
	// A tampered backup fails verification before anything is moved.
	os.WriteFile(filepath.Join(dest, "core.db"), []byte("junk"), 0o600)
	if _, err := Restore(ctx, RestoreOptions{Dir: dest, Confirm: cfg.DataDir}); errs.CodeOf(err) != errs.DBBackupFailed {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := os.Stat(cfg.DataDir); err != nil {
		t.Fatalf("a failed verification touched the data directory: %v", err)
	}
}

func TestStageRestoreFailsOnBadDatabase(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := testConfig(t)
	cfg.DataDir = filepath.Join(root, "data")
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "bk")
	if _, err := inst.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	if err := inst.Close(); err != nil {
		t.Fatal(err)
	}
	// stageRestore is the recovery-validation step. A backup whose database
	// cannot be opened must fail here with DBRestoreFailed, not silently
	// succeed. (Restore calls VerifyBackup first, which catches this earlier;
	// this test exercises the validation step directly.)
	os.WriteFile(filepath.Join(dest, "core.db"), []byte("not a database"), 0o600)
	stage := filepath.Join(root, "stage")
	err = stageRestore(ctx, dest, stage)
	if errs.CodeOf(err) != errs.DBRestoreFailed {
		t.Fatalf("stage failure: %v", err)
	}
	// The staged directory exists but the database inside it is unusable; the
	// caller (Restore) would report this as the named recovery state.
	if _, err := os.Stat(filepath.Join(stage, "core.db")); err != nil {
		t.Fatal("staged database missing")
	}
}
func TestProtectedSequence(t *testing.T) {
	dir := t.TempDir()
	if n, err := protectedPolicySequence(dir); err != nil || n != 0 {
		t.Fatalf("absent: %d %v", n, err)
	}
	if err := RecordProtectedSequence(dir, 5); err != nil {
		t.Fatal(err)
	}
	if err := RecordProtectedSequence(dir, 3); err != nil {
		t.Fatal(err) // monotonic: never moves back
	}
	if n, _ := protectedPolicySequence(dir); n != 5 {
		t.Fatalf("monotonic: %d", n)
	}
	if err := RecordProtectedSequence(dir, 6); err != nil {
		t.Fatal(err)
	}
	if n, _ := protectedPolicySequence(dir); n != 6 {
		t.Fatalf("advance: %d", n)
	}
	os.WriteFile(filepath.Join(dir, protectedStateFile), []byte("nope"), 0o600)
	if _, err := protectedPolicySequence(dir); err == nil {
		t.Fatal("damaged protected state accepted")
	}
}

func TestStageBackupAsDataDir(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := testConfig(t)
	cfg.DataDir = filepath.Join(root, "data")
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	dest := filepath.Join(root, "bk")
	if _, err := inst.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(root, "stage")
	if err := StageBackupAsDataDir(ctx, dest, stage); err != nil {
		t.Fatal(err)
	}
	cfg2 := testConfig(t)
	cfg2.DataDir = stage
	inst2, err := Open(ctx, cfg2, OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer inst2.Close()
	if inst2.Identity.InstanceID != inst.Identity.InstanceID {
		t.Fatal("staged identity differs")
	}
	if err := StageBackupAsDataDir(ctx, dest, stage); errs.CodeOf(err) != errs.DBBackupFailed {
		t.Fatalf("existing stage: %v", err)
	}
}

func TestRestoreAuditAndTempSkip(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := testConfig(t)
	cfg.DataDir = filepath.Join(root, "data")
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "bk")
	if _, err := inst.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	// A .tmp file left in the backup blob store is skipped, not staged.
	tmp := filepath.Join(dest, "blobs", "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(tmp, "junk.restore-tmp"), []byte("x"), 0o600)
	if err := inst.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(ctx, RestoreOptions{Dir: dest, Confirm: cfg.DataDir, Audit: func(string, map[string]any) {}}); err != nil {
		t.Fatal(err)
	}
	// The restored directory never sees the junk temp file.
	staged, _ := filepath.Glob(filepath.Join(cfg.DataDir, "blobs", "sha256", "**", "*.restore-tmp"))
	if len(staged) != 0 {
		t.Fatalf("temp file staged into the restored directory: %v", staged)
	}
	// The restored directory's blobs/tmp is empty (no junk was copied).
	restoredTmp, _ := filepath.Glob(filepath.Join(cfg.DataDir, "blobs", "tmp", "*"))
	if len(restoredTmp) != 0 {
		t.Fatalf("junk staged into restored tmp: %v", restoredTmp)
	}
}

func TestRestoreAuditOnSuccess(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := testConfig(t)
	cfg.DataDir = filepath.Join(root, "data")
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "bk")
	if _, err := inst.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	if err := RecordProtectedSequence(cfg.DataDir, 0); err != nil {
		t.Fatal(err)
	}
	if err := inst.Close(); err != nil {
		t.Fatal(err)
	}
	var events []string
	res, err := Restore(ctx, RestoreOptions{Dir: dest, Confirm: cfg.DataDir, Audit: func(ev string, _ map[string]any) { events = append(events, ev) }})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0] != "restore.completed" {
		t.Fatalf("events: %v", events)
	}
	if res.ValidationState != storage.HealthOK {
		t.Fatalf("validation state: %s", res.ValidationState)
	}
}
