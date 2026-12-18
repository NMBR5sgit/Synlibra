package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
)

// blobResource creates an active resource whose content lives in a blob.
func blobResource(t *testing.T, d *DB, store *blobs.Store, owner string, content []byte) string {
	t.Helper()
	ctx := context.Background()
	sha, err := store.PutBytes(content)
	if err != nil {
		t.Fatal(err)
	}
	rid := ids.New()
	err = d.WithTx(ctx, func(tx *Tx) error {
		if err := tx.UpsertBlob(ctx, sha, int64(len(content)), "text/plain"); err != nil {
			return err
		}
		if err := tx.InsertResource(ctx, &Resource{ID: rid, Type: "note", OwnerPrincipalID: owner, Scope: "personal",
			LifecycleState: "draft", TrustLevel: "locally_trusted", CreatedBy: owner, UpdatedBy: owner}); err != nil {
			return err
		}
		v := newRev(rid, 1, nil, owner)
		v.ContentJSON, v.ContentBlobHash, v.ContentFormat, v.ContentHash, v.ContentSize = nil, &sha, "text", sha, int64(len(content))
		if err := tx.InsertRevision(ctx, v); err != nil {
			return err
		}
		if err := tx.SetCurrentRevision(ctx, rid, v.ID, nil, owner); err != nil {
			return err
		}
		return tx.SetLifecycleState(ctx, rid, "active", nil, owner)
	})
	if err != nil {
		t.Fatal(err)
	}
	return sha
}

func TestIntegrityHealthy(t *testing.T) {
	d, p := openTemp(t)
	store, _ := blobs.Open(filepath.Join(filepath.Dir(p), "blobs"))
	owner := seedPrincipal(t, d, "local_user")
	blobResource(t, d, store, owner, []byte("hello"))
	rep, err := d.CheckIntegrity(context.Background(), store, CheckOptions{VerifyBlobHashes: true})
	if err != nil || rep.State != HealthOK || rep.BlobsVerified != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestIntegrityMissingCorruptOrphanTemp(t *testing.T) {
	ctx := context.Background()
	d, p := openTemp(t)
	store, _ := blobs.Open(filepath.Join(filepath.Dir(p), "blobs"))
	owner := seedPrincipal(t, d, "local_user")
	missing := blobResource(t, d, store, owner, []byte("will vanish"))
	corrupt := blobResource(t, d, store, owner, []byte("will rot"))
	mp, _ := store.Path(missing)
	os.Remove(mp)
	cp, _ := store.Path(corrupt)
	os.WriteFile(cp, []byte("will ROT"), 0o600) // same size: only hash verification catches it
	orphan, _ := store.PutBytes([]byte("no db row"))
	os.WriteFile(filepath.Join(store.TempDir(), "put-abandoned.tmp"), []byte("x"), 0o600)
	old := time.Now().Add(-2 * time.Hour)
	os.Chtimes(filepath.Join(store.TempDir(), "put-abandoned.tmp"), old, old)

	// Startup-style check (presence + size) sees the missing blob only.
	rep, err := d.CheckIntegrity(ctx, store, CheckOptions{})
	if err != nil || rep.State != HealthDegraded || len(rep.Problems) != 1 || rep.Problems[0].Subject != missing {
		t.Fatalf("startup check: %+v %v", rep, err)
	}
	// Maintenance check with hashing and repair sees both and records states.
	rep, err = d.CheckIntegrity(ctx, store, CheckOptions{VerifyBlobHashes: true, Repair: true, TempAge: time.Hour})
	if err != nil || len(rep.Problems) != 2 {
		t.Fatalf("maintenance check: %+v %v", rep, err)
	}
	if len(rep.OrphanBlobFiles) != 1 || rep.OrphanBlobFiles[0] != orphan || rep.AbandonedTemp != 1 {
		t.Fatalf("orphans/temp: %+v", rep)
	}
	for sha, want := range map[string]string{missing: "missing", corrupt: "corrupt"} {
		b, _ := d.Read().GetBlob(ctx, sha)
		if b.StorageState != want {
			t.Errorf("%s state %s want %s", sha, b.StorageState, want)
		}
	}
	evs, _ := d.Read().AuditEvents(ctx, AuditFilter{EventTypes: []string{"integrity.blob_state_changed"}})
	if len(evs) != 1 {
		t.Fatalf("integrity audit events: %d", len(evs))
	}
	// Restoring the file and re-checking marks it available again.
	store.PutBytes([]byte("will vanish"))
	d.CheckIntegrity(ctx, store, CheckOptions{Repair: true})
	if b, _ := d.Read().GetBlob(ctx, missing); b.StorageState != "available" {
		t.Fatalf("not restored: %s", b.StorageState)
	}
}

func TestIntegrityAuditAndPolicyProblems(t *testing.T) {
	ctx := context.Background()
	d, _ := openTemp(t)
	d.WithTx(ctx, func(tx *Tx) error {
		return tx.AppendAudit(ctx, &AuditEvent{EventType: "test.event", Result: "success"})
	})
	// Bypass the append-only trigger to simulate tampering at file level.
	d.w.Exec("DROP TRIGGER trg_audit_no_update")
	d.w.Exec("UPDATE audit_events SET result = 'failed'")
	// Active policy pointing at a rejected bundle (FK-valid, semantically invalid).
	rejected := ids.New()
	if _, err := d.w.Exec(`INSERT INTO policy_bundles(id, organization_id, policy_sequence, schema_version, issued_at, received_at,
		signing_key_id, manifest_json, signature, bundle_hash, status) VALUES (?, 'org', 3, '1.0.0', 'x', 'x', 'k', '{}', x'00', ?, 'rejected')`,
		rejected, string(make([]byte, 0))+"0000000000000000000000000000000000000000000000000000000000000000"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.w.Exec("INSERT INTO policy_state(singleton_id, active_bundle_id, active_sequence, updated_at) VALUES (1, ?, 3, 'x')", rejected); err != nil {
		t.Fatal(err)
	}
	rep, err := d.CheckIntegrity(ctx, nil, CheckOptions{RequiredSettings: []string{"core.instance_id"}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.State != HealthRecoveryRequired || rep.AuditFirstBadSeq != 1 {
		t.Fatalf("%+v", rep)
	}
	checks := map[string]bool{}
	for _, p := range rep.Problems {
		checks[p.Check] = true
	}
	for _, c := range []string{"audit_chain", "singleton", "policy_state"} {
		if !checks[c] {
			t.Errorf("missing problem %s in %+v", c, rep.Problems)
		}
	}
}

func TestIntegrityForeignKeyViolationReportedNotFatal(t *testing.T) {
	ctx := context.Background()
	d, _ := openTemp(t)
	// The writer pool has exactly one connection: always return it, even on
	// failure, or Close (wal_checkpoint) would block forever.
	func() {
		conn, err := d.w.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		defer conn.ExecContext(ctx, "PRAGMA foreign_keys = ON")
		conn.ExecContext(ctx, "PRAGMA foreign_keys = OFF")
		if _, err := conn.ExecContext(ctx, `INSERT INTO acknowledgments(id, requirement_id, principal_id, acknowledged_at, evidence_type,
			evidence_json, verification_status, created_at) VALUES (?, 'req', ?, 'x', 'test', '{}', 'verified', 'x')`, ids.New(), ids.New()); err != nil {
			t.Error(err)
		}
	}()
	if t.Failed() {
		return
	}
	rep, err := d.CheckIntegrity(ctx, nil, CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.State != HealthRecoveryRequired || len(rep.Problems) == 0 || rep.Problems[0].Check != "foreign_keys" {
		t.Fatalf("%+v", rep)
	}
}
