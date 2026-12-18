package storage

import (
	"context"
	"database/sql"
	"os"

	"github.com/synlibra/synlibra/internal/errs"
)

// VerifyDatabaseFile opens a database file read-only (without migrating it)
// and runs SQLite integrity and foreign-key checks.
func VerifyDatabaseFile(ctx context.Context, path string) error {
	if _, err := os.Stat(path); err != nil {
		return errs.Wrap(errs.DBIOFailure, "database file missing", err)
	}
	db, err := sql.Open("sqlite", uriPath(path)+"?mode=ro&_pragma=foreign_keys(1)")
	if err != nil {
		return errs.Wrap(errs.DBIOFailure, "database cannot be opened", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	return integrityOn(ctx, db)
}
