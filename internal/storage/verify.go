package storage

import (
	"context"
	"database/sql"
	"os"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

// VerifyDatabaseFile opens a database file read-only (without migrating it)
// and runs SQLite integrity and foreign-key checks.
func VerifyDatabaseFile(ctx context.Context, path string) error {
	return InspectReadOnly(ctx, path, func(Q) error { return nil })
}

// InspectReadOnly opens path read-only (never migrating or creating it), runs
// integrity and FK checks, then calls fn with a read-only querier. Used for
// backup verification and offline diagnosis.
func InspectReadOnly(ctx context.Context, path string, fn func(Q) error) error {
	if _, err := os.Stat(path); err != nil {
		return errs.Wrap(errs.DBIOFailure, "database file missing", err)
	}
	db, err := sql.Open("sqlite", uriPath(path)+"?mode=ro&_pragma=foreign_keys(1)&_pragma=query_only(1)")
	if err != nil {
		return errs.Wrap(errs.DBIOFailure, "database cannot be opened", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := integrityOn(ctx, db); err != nil {
		return err
	}
	return fn(Q{q: db, clock: clock.System{}})
}
