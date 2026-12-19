package storage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/ids"
)

// A real schema-v1 database (as created by Phase 0-3 builds) upgrades to the
// latest version:
// a pre-upgrade backup is taken, existing data survives, and the
// authorization-generation triggers are live afterwards.
func TestUpgradeV1ToV2AuthzTriggers(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := filepath.Join(dir, "core.db")
	v1, err := Open(ctx, p, Options{Create: true, Migrations: Embedded()[:1]})
	if err != nil {
		t.Fatal(err)
	}
	pid := ids.New()
	err = v1.WithTx(ctx, func(tx *Tx) error {
		if err := tx.SetSetting(ctx, SettingCoreInstanceID, ids.New(), nil); err != nil {
			return err
		}
		if err := tx.SetSetting(ctx, SettingAuthzGeneration, int64(1), nil); err != nil {
			return err
		}
		return tx.InsertPrincipal(ctx, &Principal{ID: pid, Type: "local_user", DisplayName: "u", Source: "local", Status: "active"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if g, _, _ := v1.Read().Generations(ctx); g != 1 {
		t.Fatalf("v1 has no triggers; generation should stay 1, got %d", g)
	}
	v1.Close()

	d, err := Open(ctx, p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if v, _ := d.SchemaVersion(ctx); v != LatestVersion() {
		t.Fatalf("schema version %d", v)
	}
	if pr, _ := d.Read().GetPrincipal(ctx, pid); pr == nil {
		t.Fatal("data lost in upgrade")
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "backups"))
	if len(entries) == 0 {
		t.Fatal("no pre-upgrade backup")
	}
	if err := d.WithTx(ctx, func(tx *Tx) error { return tx.SetPrincipalStatus(ctx, pid, "disabled") }); err != nil {
		t.Fatal(err)
	}
	if g, _, _ := d.Read().Generations(ctx); g != 2 {
		t.Fatalf("generation after upgrade + status change = %d, want 2", g)
	}
}

// A schema-v2 database (Phase 4-5 builds) upgrades to v3: existing import
// jobs survive with the new columns NULL, and provenance is append-only.
func TestUpgradeV2ToV3Packages(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "core.db")
	v2, err := Open(ctx, p, Options{Create: true, Migrations: Embedded()[:2]})
	if err != nil {
		t.Fatal(err)
	}
	pid, jid := ids.New(), ids.New()
	err = v2.WithTx(ctx, func(tx *Tx) error {
		if err := tx.SetSetting(ctx, SettingCoreInstanceID, ids.New(), nil); err != nil {
			return err
		}
		if err := tx.InsertPrincipal(ctx, &Principal{ID: pid, Type: "local_user", DisplayName: "u", Source: "local", Status: "active"}); err != nil {
			return err
		}
		_, err := tx.tx.ExecContext(ctx, `INSERT INTO import_jobs(id, package_hash, source, operation, status, created_at, updated_at, created_by)
			VALUES (?, ?, 'test', 'copy', 'received', ?, ?, ?)`, jid, strings.Repeat("a", 64), tx.NowText(), tx.NowText(), pid)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	v2.Close()
	d, err := Open(ctx, p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if v, _ := d.SchemaVersion(ctx); v != LatestVersion() {
		t.Fatalf("schema version %d", v)
	}
	j, err := d.Read().GetImportJob(ctx, jid)
	if err != nil || j == nil || j.PackageBlob != nil || j.ExpiresAt != nil || j.Status != "received" {
		t.Fatalf("job after upgrade: %+v %v", j, err)
	}
	// The final status update is compare-and-swap.
	err = d.WithTx(ctx, func(tx *Tx) error { return tx.SetImportJobStatus(ctx, jid, "validated", "committed") })
	if err == nil {
		t.Fatal("status CAS from the wrong state succeeded")
	}
}

// A schema-v3 database (Phase 6-8 builds) upgrades to the latest version:
// existing data survives, the sync state singleton appears with its defaults,
// the credential columns added in v5 are usable, and the audit-acknowledgment
// monotonicity trigger is live.
func TestUpgradeV3ToV5SyncTables(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "core.db")
	v3, err := Open(ctx, p, Options{Create: true, Migrations: Embedded()[:3]})
	if err != nil {
		t.Fatal(err)
	}
	pid := ids.New()
	err = v3.WithTx(ctx, func(tx *Tx) error {
		if err := tx.SetSetting(ctx, SettingCoreInstanceID, ids.New(), nil); err != nil {
			return err
		}
		return tx.InsertPrincipal(ctx, &Principal{ID: pid, Type: "local_user", DisplayName: "u", Source: "local", Status: "active"})
	})
	if err != nil {
		t.Fatal(err)
	}
	v3.Close()
	d, err := Open(ctx, p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if v, _ := d.SchemaVersion(ctx); v != LatestVersion() {
		t.Fatalf("schema version %d", v)
	}
	if pr, _ := d.Read().GetPrincipal(ctx, pid); pr == nil {
		t.Fatal("data lost in upgrade")
	}
	// The singleton from migration 0004 exists with defaults.
	ss, err := d.Read().GetSyncState(ctx)
	if err != nil || ss.SubscriptionState != "active" || ss.CredentialExpiresAt != nil || ss.LastRemoteCode != nil {
		t.Fatalf("sync state after upgrade: %+v %v", ss, err)
	}
	// The v5 columns round-trip, and the acknowledgment trigger is live.
	err = d.WithTx(ctx, func(tx *Tx) error {
		ss.CredentialExpiresAt = ptr("2027-01-01T00:00:00.000Z")
		ss.LastRemoteCode = ptr("SYNC_INTERNAL_ERROR")
		return tx.PutSyncState(ctx, ss)
	})
	if err != nil {
		t.Fatal(err)
	}
	ss, err = d.Read().GetSyncState(ctx)
	if err != nil || ss.CredentialExpiresAt == nil || *ss.CredentialExpiresAt != "2027-01-01T00:00:00.000Z" ||
		ss.LastRemoteCode == nil || *ss.LastRemoteCode != "SYNC_INTERNAL_ERROR" {
		t.Fatalf("credential columns: %+v %v", ss, err)
	}
	err = d.WithTx(ctx, func(tx *Tx) error {
		ss.AuditAckedSequence = -1
		return tx.PutSyncState(ctx, ss)
	})
	if err == nil {
		t.Fatal("audit acknowledgment moved backward after upgrade")
	}
}

func ptr(s string) *string { return &s }
