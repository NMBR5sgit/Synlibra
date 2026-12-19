package storage

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Migration is one numbered, checksummed schema migration.
type Migration struct {
	Version int
	ID      string
	SQL     string
}

// Checksum is the SHA-256 of the migration contents.
func (m Migration) Checksum() string {
	h := sha256.Sum256([]byte(m.SQL))
	return hex.EncodeToString(h[:])
}

// Embedded returns the compiled-in migrations in version order.
func Embedded() []Migration {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		panic(err)
	}
	var out []Migration
	for _, e := range entries {
		name := e.Name()
		num, _, ok := strings.Cut(name, "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil {
			panic("bad migration name " + name)
		}
		b, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			panic(err)
		}
		// Normalize line endings so checksums are platform independent.
		sqlText := strings.ReplaceAll(string(b), "\r\n", "\n")
		out = append(out, Migration{Version: v, ID: strings.TrimSuffix(name, ".sql"), SQL: sqlText})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	for i, m := range out {
		if m.Version != i+1 {
			panic(fmt.Sprintf("migration versions must be contiguous from 1; got %d at %d", m.Version, i))
		}
	}
	return out
}

// LatestVersion is the schema version this build supports.
func LatestVersion() int { m := Embedded(); return m[len(m)-1].Version }

const migrationsTable = `CREATE TABLE IF NOT EXISTS schema_migrations (
  version               INTEGER PRIMARY KEY,
  migration_id          TEXT NOT NULL UNIQUE,
  checksum              TEXT NOT NULL CHECK (length(checksum) = 64),
  applied_at            TEXT NOT NULL,
  execution_duration_ms INTEGER NOT NULL CHECK (execution_duration_ms >= 0)
) STRICT`

type appliedMigration struct {
	version  int
	id       string
	checksum string
}

func (d *DB) appliedMigrations(ctx context.Context) ([]appliedMigration, error) {
	rows, err := d.w.QueryContext(ctx, "SELECT version, migration_id, checksum FROM schema_migrations ORDER BY version")
	if err != nil {
		return nil, classify(err, "migration registry cannot be read")
	}
	defer rows.Close()
	var out []appliedMigration
	for rows.Next() {
		var a appliedMigration
		if err := rows.Scan(&a.version, &a.id, &a.checksum); err != nil {
			return nil, classify(err, "migration registry cannot be read")
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SchemaVersion returns the highest applied migration version.
func (d *DB) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	err := d.w.QueryRowContext(ctx, "SELECT ifnull(max(version),0) FROM schema_migrations").Scan(&v)
	return v, classify(err, "schema version cannot be read")
}

func (d *DB) applyMigrations(ctx context.Context) error {
	if _, err := d.w.ExecContext(ctx, migrationsTable); err != nil {
		return classify(err, "migration registry cannot be created")
	}
	applied, err := d.appliedMigrations(ctx)
	if err != nil {
		return err
	}
	known := map[int]Migration{}
	for _, m := range d.migrations {
		known[m.Version] = m
	}
	maxApplied := 0
	for i, a := range applied {
		if a.version != i+1 {
			return errs.New(errs.DBIntegrityFailure, "migration history is not contiguous")
		}
		m, ok := known[a.version]
		if !ok {
			return errs.Newf(errs.DBSchemaUnsupported, "database schema version %d is newer than this Core supports", a.version)
		}
		if m.Checksum() != a.checksum || m.ID != a.id {
			return errs.Newf(errs.DBIntegrityFailure, "applied migration %s does not match its recorded checksum", a.id)
		}
		maxApplied = a.version
	}
	var pending []Migration
	for _, m := range d.migrations {
		if m.Version > maxApplied {
			pending = append(pending, m)
		}
	}
	if len(pending) == 0 {
		return nil
	}
	if maxApplied > 0 {
		if _, err := d.backupBeforeMigration(ctx, maxApplied); err != nil {
			return err
		}
	}
	for _, m := range pending {
		start := time.Now()
		tx, err := d.w.BeginTx(ctx, nil)
		if err != nil {
			return classify(err, "migration transaction could not start")
		}
		if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
			tx.Rollback()
			return errs.Wrap(errs.DBMigrationFailed, fmt.Sprintf("migration %s failed", m.ID), err)
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO schema_migrations(version, migration_id, checksum, applied_at, execution_duration_ms) VALUES (?,?,?,?,?)",
			m.Version, m.ID, m.Checksum(), clock.Format(d.clock.Now()), time.Since(start).Milliseconds()); err != nil {
			tx.Rollback()
			return errs.Wrap(errs.DBMigrationFailed, fmt.Sprintf("migration %s could not be recorded", m.ID), err)
		}
		if err := tx.Commit(); err != nil {
			return errs.Wrap(errs.DBMigrationFailed, fmt.Sprintf("migration %s could not commit", m.ID), err)
		}
	}
	return d.checkSQLiteIntegrity(ctx)
}

func (d *DB) backupBeforeMigration(ctx context.Context, from int) (string, error) {
	if err := os.MkdirAll(d.backupDir, 0o700); err != nil {
		return "", errs.Wrap(errs.DBBackupFailed, "backup directory cannot be created", err)
	}
	name := fmt.Sprintf("pre-migration-v%d-%s.db", from, d.clock.Now().UTC().Format("20060102T150405.000Z"))
	dst := filepath.Join(d.backupDir, strings.ReplaceAll(name, ":", ""))
	if err := d.vacuumInto(ctx, dst); err != nil {
		return "", err
	}
	if err := VerifyDatabaseFile(ctx, dst); err != nil {
		return "", errs.Wrap(errs.DBBackupFailed, "pre-migration backup failed verification", err)
	}
	return dst, nil
}

// CheckIntegrityOnly runs SQLite's own integrity check (PRAGMA integrity_check)
// and the foreign-key wiring check without touching anything else.
func (d *DB) CheckIntegrityOnly(ctx context.Context) error { return integrityOn(ctx, d.w) }

// VacuumInto writes a consistent, WAL-safe copy of the database to dst
// (which must not exist).
func (d *DB) VacuumInto(ctx context.Context, dst string) error { return d.vacuumInto(ctx, dst) }

func (d *DB) vacuumInto(ctx context.Context, dst string) error {
	if _, err := os.Stat(dst); err == nil {
		return errs.New(errs.DBBackupFailed, "backup destination already exists")
	}
	if _, err := d.w.ExecContext(ctx, "VACUUM INTO ?", dst); err != nil {
		return errs.Wrap(errs.DBBackupFailed, "consistent backup could not be written", err)
	}
	return nil
}

func (d *DB) checkSQLiteIntegrity(ctx context.Context) error {
	return integrityOn(ctx, d.w)
}

func integrityOn(ctx context.Context, q querier) error {
	rows, err := q.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return classify(err, "integrity check could not run")
	}
	var results []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		results = append(results, s)
	}
	rows.Close()
	if len(results) != 1 || results[0] != "ok" {
		return errs.New(errs.DBIntegrityFailure, "SQLite integrity check failed").
			WithDetails(map[string]any{"problems": len(results)})
	}
	frows, err := q.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return classify(err, "foreign key check could not run")
	}
	defer frows.Close()
	if frows.Next() {
		return errs.New(errs.DBForeignKeyFailure, "foreign key check found violations")
	}
	return nil
}
