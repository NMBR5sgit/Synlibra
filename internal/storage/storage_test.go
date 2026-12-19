package storage

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
)

func openTemp(t *testing.T) (*DB, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "core.db")
	d, err := Open(context.Background(), p, Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, p
}

func TestFreshInitAndReopen(t *testing.T) {
	ctx := context.Background()
	d, p := openTemp(t)
	v, err := d.SchemaVersion(ctx)
	if err != nil || v != LatestVersion() {
		t.Fatalf("version %d err %v", v, err)
	}
	d.Close()
	// Reopen without Create works and does not re-run migrations.
	d2, err := Open(ctx, p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	var n int
	d2.w.QueryRow("SELECT count(*) FROM schema_migrations").Scan(&n)
	if n != LatestVersion() {
		t.Fatalf("migrations applied %d times", n)
	}
}

func TestMissingDatabaseNotSilentlyCreated(t *testing.T) {
	p := filepath.Join(t.TempDir(), "absent.db")
	_, err := Open(context.Background(), p, Options{})
	if errs.CodeOf(err) != errs.DBNotInitialized {
		t.Fatalf("got %v", err)
	}
	if _, statErr := os.Stat(p); statErr == nil {
		t.Fatal("database file was created")
	}
}

func TestForeignKeysOnEveryConnection(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	// Hit several reader connections concurrently.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := d.ReadTx(ctx, func(q Q) error {
				var fk int
				if err := q.q.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
					return err
				}
				if fk != 1 {
					t.Error("foreign keys off on reader")
				}
				time.Sleep(5 * time.Millisecond)
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	// FK violation through writer is rejected.
	err := d.WithTx(ctx, func(tx *Tx) error {
		return tx.AddMembership(ctx, ids.New(), ids.New(), ids.New())
	})
	if err == nil {
		t.Fatal("FK violation accepted")
	}
}

func TestChecksumMismatchDetected(t *testing.T) {
	ctx := context.Background()
	d, p := openTemp(t)
	d.Close()
	ms := Embedded()
	ms[0].SQL += "\n-- tampered"
	_, err := Open(ctx, p, Options{Migrations: ms})
	if errs.CodeOf(err) != errs.DBIntegrityFailure {
		t.Fatalf("got %v", err)
	}
}

func TestUnsupportedNewerSchema(t *testing.T) {
	ctx := context.Background()
	d, p := openTemp(t)
	_, err := d.w.Exec("INSERT INTO schema_migrations VALUES (?, 'future', ?, '2030-01-01T00:00:00.000Z', 0)", LatestVersion()+1, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	_, err = Open(ctx, p, Options{})
	if errs.CodeOf(err) != errs.DBSchemaUnsupported {
		t.Fatalf("got %v", err)
	}
}

func TestMigrationUpgradeBacksUpAndFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := filepath.Join(dir, "core.db")
	base := Embedded()
	d, err := Open(ctx, p, Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	// Seed data that must survive.
	if err := d.WithTx(ctx, func(tx *Tx) error { return tx.SetSetting(ctx, "test.keep", "yes", nil) }); err != nil {
		t.Fatal(err)
	}
	d.Close()

	// A failing migration (second statement invalid) must not partially apply.
	bad := append(append([]Migration{}, base...), Migration{Version: len(base) + 1, ID: "9999_bad",
		SQL: "CREATE TABLE half_applied(x INTEGER) STRICT; THIS IS NOT SQL;"})
	_, err = Open(ctx, p, Options{Migrations: bad})
	if errs.CodeOf(err) != errs.DBMigrationFailed {
		t.Fatalf("got %v", err)
	}
	d, err = Open(ctx, p, Options{})
	if err != nil {
		t.Fatalf("db unusable after failed migration: %v", err)
	}
	var n int
	d.w.QueryRow("SELECT count(*) FROM sqlite_master WHERE name = 'half_applied'").Scan(&n)
	if n != 0 {
		t.Fatal("failed migration partially applied")
	}
	d.Close()

	// A good migration upgrades, keeps data, and leaves a verified backup.
	good := append(append([]Migration{}, base...), Migration{Version: len(base) + 1, ID: "9999_good",
		SQL: "CREATE TABLE extra(x INTEGER) STRICT;"})
	d, err = Open(ctx, p, Options{Migrations: good})
	if err != nil {
		t.Fatal(err)
	}
	var keep string
	if ok, _ := d.Read().GetSetting(ctx, "test.keep", &keep); !ok || keep != "yes" {
		t.Fatal("data lost in migration")
	}
	d.Close()
	backups, _ := filepath.Glob(filepath.Join(dir, "backups", "pre-migration-v*.db"))
	if len(backups) == 0 {
		t.Fatal("no pre-migration backup")
	}
	for _, b := range backups {
		if err := VerifyDatabaseFile(ctx, b); err != nil {
			t.Fatalf("backup invalid: %v", err)
		}
	}
}

func TestAuditAppendOnlyAndChain(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		err := d.WithTx(ctx, func(tx *Tx) error {
			return tx.AppendAudit(ctx, &AuditEvent{EventType: "test.event", Result: "informational", Details: map[string]any{"n": i}})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if bad, err := d.Read().VerifyAuditChain(ctx); err != nil || bad != 0 {
		t.Fatalf("chain broken at %d: %v", bad, err)
	}
	if _, err := d.w.Exec("UPDATE audit_events SET result = 'success'"); err == nil {
		t.Fatal("audit update allowed")
	}
	if _, err := d.w.Exec("DELETE FROM audit_events"); err == nil {
		t.Fatal("audit delete allowed")
	}
	// Tamper detection: bypass triggers by dropping them is out of scope; instead verify
	// that a forged row with wrong hash is detected.
	_, err := d.w.Exec(`INSERT INTO audit_events(id, event_sequence, occurred_at, recorded_at, event_type, result, details_json, prev_hash, event_hash)
		VALUES (?, 6, 'x', 'x', 'forged.event', 'success', '{}', ?, ?)`, ids.New(), strings.Repeat("0", 64), strings.Repeat("1", 64))
	if err != nil {
		t.Fatal(err)
	}
	if bad, _ := d.Read().VerifyAuditChain(ctx); bad != 6 {
		t.Fatalf("forgery not detected, bad=%d", bad)
	}
}

// TestConcurrentAuditAppends proves the audit chain survives concurrent
// appends: the single writer connection serializes transactions and the
// UNIQUE sequence constraint makes any race fail loudly instead of forking
// the chain. The chain verifies intact and the sequence is contiguous.
func TestConcurrentAuditAppends(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	const workers, each = 8, 25
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures []error
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				err := d.WithTx(ctx, func(tx *Tx) error {
					return tx.AppendAudit(ctx, &AuditEvent{EventType: "test.concurrent", Result: "informational", Details: map[string]any{"w": w, "i": i}})
				})
				if err != nil {
					mu.Lock()
					failures = append(failures, err)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if len(failures) > 0 {
		t.Fatalf("concurrent append failed: %v", failures[0])
	}
	if bad, err := d.Read().VerifyAuditChain(ctx); err != nil || bad != 0 {
		t.Fatalf("chain broken at %d: %v", bad, err)
	}
	var n int
	if err := d.Read().q.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_events").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != workers*each {
		t.Fatalf("events %d, want %d", n, workers*each)
	}
}

func TestAuditRejectsSecrets(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	err := d.WithTx(ctx, func(tx *Tx) error {
		return tx.AppendAudit(ctx, &AuditEvent{EventType: "test.event", Result: "success", Details: map[string]any{"api_key": "x"}})
	})
	if err == nil {
		t.Fatal("secret accepted in audit")
	}
}

func TestFailedTxEmitsNoChange(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	err := d.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.AppendChange(ctx, "resource", "x", "created", 1, nil); err != nil {
			return err
		}
		return errs.New(errs.SystemInternal, "boom")
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if s, _ := d.Read().LatestChangeSequence(ctx); s != 0 {
		t.Fatalf("rolled-back change visible: %d", s)
	}
	for i := 0; i < 3; i++ {
		d.WithTx(ctx, func(tx *Tx) error { _, err := tx.AppendChange(ctx, "resource", "x", "updated", 1, nil); return err })
	}
	ch, more, err := d.Read().ChangesSince(ctx, 0, 2)
	if err != nil || len(ch) != 2 || !more || ch[0].Sequence >= ch[1].Sequence {
		t.Fatalf("%v %v %v", ch, more, err)
	}
}

func TestBusyTimeoutAcrossProcesses(t *testing.T) {
	// A second independent connection holding a write lock makes our writer
	// wait for the busy timeout and then fail with CORE.DB.BUSY.
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "core.db")
	d, err := Open(ctx, p, Options{Create: true, BusyTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	other, err := sql.Open("sqlite", uriPath(p)+"?mode=rw&_pragma=busy_timeout(0)")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	conn, _ := other.Conn(ctx)
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = d.WithTx(ctx, func(tx *Tx) error { return tx.SetSetting(ctx, "k", 1, nil) })
	if errs.CodeOf(err) != errs.DBBusy {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) < 150*time.Millisecond {
		t.Fatal("busy timeout not honoured")
	}
	conn.ExecContext(ctx, "ROLLBACK")
	if err := d.WithTx(ctx, func(tx *Tx) error { return tx.SetSetting(ctx, "k", 1, nil) }); err != nil {
		t.Fatalf("after release: %v", err)
	}
}
