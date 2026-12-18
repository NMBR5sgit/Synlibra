package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/ids"
)

// A real schema-v1 database (as created by Phase 0-3 builds) upgrades to v2:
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
	if v, _ := d.SchemaVersion(ctx); v != 2 {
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
