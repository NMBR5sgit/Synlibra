// Package storage owns the SQLite database (Core DB spec). It is the only
// package that issues SQL; other modules use its typed methods (DB spec §16).
//
// Connection model: one writer connection (BEGIN IMMEDIATE, serializes writes
// in-process) and a pool of query_only reader connections. WAL mode gives
// readers snapshot isolation concurrent with the writer.
package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

// MinSQLiteVersion is the pinned minimum SQLite version (STRICT tables, JSON1,
// RETURNING). The bundled modernc build is checked at open.
const MinSQLiteVersion = "3.45.0"

// Options configure Open.
type Options struct {
	// Create permits creating a new database file. When false, a missing
	// database is an error (DB spec §3: never silently create a replacement).
	Create      bool
	BusyTimeout time.Duration
	ReadConns   int
	Clock       clock.Clock
	// Migrations overrides the embedded migration set (tests only).
	Migrations []Migration
	// BackupDir receives pre-migration backups. Default: <dir>/backups.
	BackupDir string
}

// DB is the Core database handle.
type DB struct {
	w, r       *sql.DB
	path       string
	clock      clock.Clock
	migrations []Migration
	backupDir  string
}

// Path returns the database file path.
func (d *DB) Path() string { return d.path }

// Clock returns the database clock.
func (d *DB) Clock() clock.Clock { return d.clock }

func uriPath(p string) string {
	p = filepath.ToSlash(p)
	r := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23", " ", "%20")
	p = r.Replace(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p // file:///H:/... form on Windows
	}
	return "file://" + p
}

func dsn(path, mode string, busy time.Duration, writer bool) string {
	q := []string{
		"mode=" + mode,
		"_pragma=foreign_keys(1)",
		fmt.Sprintf("_pragma=busy_timeout(%d)", busy.Milliseconds()),
		"_pragma=synchronous(FULL)",
		"_pragma=trusted_schema(0)",
	}
	if writer {
		q = append(q, "_pragma=journal_mode(WAL)", "_txlock=immediate")
	} else {
		q = append(q, "_pragma=query_only(1)", "_txlock=deferred")
	}
	return uriPath(path) + "?" + strings.Join(q, "&")
}

// Open opens (and with opts.Create, creates) the database and applies
// migrations. It verifies migration checksums and runs startup checks.
func Open(ctx context.Context, path string, opts Options) (*DB, error) {
	if opts.BusyTimeout <= 0 {
		opts.BusyTimeout = 5 * time.Second
	}
	if opts.ReadConns <= 0 {
		opts.ReadConns = 8
	}
	if opts.Clock == nil {
		opts.Clock = clock.System{}
	}
	if opts.Migrations == nil {
		opts.Migrations = Embedded()
	}
	if opts.BackupDir == "" {
		opts.BackupDir = filepath.Join(filepath.Dir(path), "backups")
	}
	mode := "rw"
	if _, err := os.Stat(path); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, errs.Wrap(errs.DBIOFailure, "database file cannot be accessed", err)
		}
		if !opts.Create {
			return nil, errs.New(errs.DBNotInitialized, "database is not initialized")
		}
		mode = "rwc"
	}
	w, err := sql.Open("sqlite", dsn(path, mode, opts.BusyTimeout, true))
	if err != nil {
		return nil, errs.Wrap(errs.DBIOFailure, "database cannot be opened", err)
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	d := &DB{w: w, path: path, clock: opts.Clock, migrations: opts.Migrations, backupDir: opts.BackupDir}
	if err := d.checkConnection(ctx, w, true); err != nil {
		w.Close()
		return nil, err
	}
	if err := d.applyMigrations(ctx); err != nil {
		w.Close()
		return nil, err
	}
	r, err := sql.Open("sqlite", dsn(path, "rw", opts.BusyTimeout, false))
	if err != nil {
		w.Close()
		return nil, errs.Wrap(errs.DBIOFailure, "database cannot be opened", err)
	}
	r.SetMaxOpenConns(opts.ReadConns)
	r.SetMaxIdleConns(opts.ReadConns)
	d.r = r
	if err := d.checkConnection(ctx, r, false); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func (d *DB) checkConnection(ctx context.Context, db *sql.DB, writer bool) error {
	var ver string
	if err := db.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&ver); err != nil {
		return classify(err, "database cannot be opened")
	}
	if compareVersion(ver, MinSQLiteVersion) < 0 {
		return errs.Newf(errs.DBSchemaUnsupported, "SQLite %s is older than the required minimum %s", ver, MinSQLiteVersion)
	}
	var fk int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		return errs.New(errs.DBIntegrityFailure, "foreign keys are not enabled on the connection")
	}
	if writer {
		var jm string
		if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&jm); err != nil || !strings.EqualFold(jm, "wal") {
			return errs.New(errs.DBIOFailure, "WAL journal mode could not be enabled")
		}
	}
	return nil
}

func compareVersion(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(pa) {
			fmt.Sscan(pa[i], &x)
		}
		if i < len(pb) {
			fmt.Sscan(pb[i], &y)
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Close closes both pools; WAL is checkpointed by SQLite on last close.
func (d *DB) Close() error {
	var e1, e2 error
	if d.r != nil {
		e1 = d.r.Close()
	}
	if d.w != nil {
		_, _ = d.w.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
		e2 = d.w.Close()
	}
	return errors.Join(e1, e2)
}

// querier is satisfied by *sql.DB, *sql.Conn and *sql.Tx.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Q exposes typed read operations over any querier.
type Q struct {
	q     querier
	clock clock.Clock
}

// Tx is a write transaction. All typed write operations hang off Tx.
type Tx struct {
	Q
	tx          *sql.Tx
	now         time.Time
	afterCommit []func()
}

// Now returns the transaction's fixed timestamp (single "now" per tx).
func (t *Tx) Now() time.Time { return t.now }

// NowText returns Now in canonical layout.
func (t *Tx) NowText() string { return clock.Format(t.now) }

// AfterCommit registers fn to run after a successful commit (cache invalidation).
func (t *Tx) AfterCommit(fn func()) { t.afterCommit = append(t.afterCommit, fn) }

// WithTx runs fn in a BEGIN IMMEDIATE transaction. fn's error rolls back.
func (d *DB) WithTx(ctx context.Context, fn func(*Tx) error) error {
	sqltx, err := d.w.BeginTx(ctx, nil)
	if err != nil {
		return classify(err, "transaction could not start")
	}
	t := &Tx{Q: Q{q: sqltx, clock: d.clock}, tx: sqltx, now: d.clock.Now()}
	if err := fn(t); err != nil {
		_ = sqltx.Rollback()
		return err
	}
	if err := sqltx.Commit(); err != nil {
		_ = sqltx.Rollback()
		return classify(err, "transaction could not commit")
	}
	for _, f := range t.afterCommit {
		f()
	}
	return nil
}

// ReadTx runs fn in a read transaction (consistent snapshot).
func (d *DB) ReadTx(ctx context.Context, fn func(Q) error) error {
	sqltx, err := d.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return classify(err, "read transaction could not start")
	}
	defer sqltx.Rollback()
	return fn(Q{q: sqltx, clock: d.clock})
}

// Read returns a Q over the reader pool (single statements, no snapshot guarantee
// across calls).
func (d *DB) Read() Q { return Q{q: d.r, clock: d.clock} }

// classify maps driver errors to registered error codes; the raw error is kept
// as an internal cause only.
func classify(err error, msg string) error {
	if err == nil {
		return nil
	}
	var e *errs.E
	if errors.As(err, &e) {
		return err
	}
	if errors.Is(err, context.Canceled) {
		return errs.Wrap(errs.APICancelled, "", err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errs.Wrap(errs.APITimeout, "", err)
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		switch se.Code() & 0xff {
		case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
			return errs.Wrap(errs.DBBusy, "", err)
		case sqlite3.SQLITE_CONSTRAINT:
			if se.Code() == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY {
				return errs.Wrap(errs.DBForeignKeyFailure, "", err)
			}
			return errs.Wrap(errs.DBIntegrityFailure, "a database constraint rejected the change", err)
		case sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB:
			return errs.Wrap(errs.DBIntegrityFailure, "", err)
		case sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_READONLY:
			return errs.Wrap(errs.DBIOFailure, "", err)
		}
	}
	return errs.Wrap(errs.DBIOFailure, msg, err)
}

// IsConstraint reports whether err is a constraint/trigger rejection.
func IsConstraint(err error) bool {
	var se *sqlite.Error
	return errors.As(err, &se) && se.Code()&0xff == sqlite3.SQLITE_CONSTRAINT
}
