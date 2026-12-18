// Package platform isolates operating-system specifics: default paths, private
// directory creation, the exclusive Core process lock and the current user's
// OS identity.
package platform

import (
	"errors"
	"os"
	"path/filepath"
)

// ErrLocked is returned when another process holds the Core lock.
var ErrLocked = errors.New("data directory is locked by another Core process")

// Lock is an exclusive inter-process lock on a data directory.
type Lock struct {
	f *os.File
}

// AcquireLock takes the exclusive lock file <dir>/core.lock (non-blocking).
func AcquireLock(dir string) (*Lock, error) {
	f, err := os.OpenFile(filepath.Join(dir, "core.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, err
	}
	return &Lock{f: f}, nil
}

// Release releases the lock.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	_ = unlockFile(l.f)
	err := l.f.Close()
	l.f = nil
	return err
}

// EnsurePrivateDir creates dir (and parents) and restricts it to the current
// user (owner-only). It refuses symlinked directories.
func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing symlinked directory")
	}
	if !fi.IsDir() {
		return errors.New("not a directory")
	}
	return restrictToOwner(dir)
}
