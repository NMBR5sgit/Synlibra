//go:build !windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"
)

// DefaultDataDir returns the per-user data directory.
func DefaultDataDir() string {
	home, _ := os.UserHomeDir()
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "Synlibra", "data")
	}
	if x := os.Getenv("XDG_DATA_HOME"); x != "" && filepath.IsAbs(x) {
		return filepath.Join(x, "synlibra")
	}
	return filepath.Join(home, ".local", "share", "synlibra")
}

// DefaultEndpoint returns the Core API spec §2.2 socket location.
func DefaultEndpoint() string {
	if runtime.GOOS == "darwin" {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "Library", "Application Support", "Synlibra", "run", "core-v1.sock")
	}
	return fmt.Sprintf("/run/user/%d/synlibra/core-v1.sock", os.Getuid())
}

// ValidateEndpoint requires an absolute socket path within the sun_path limit.
func ValidateEndpoint(ep string) error {
	if !filepath.IsAbs(ep) {
		return errors.New("socket path must be absolute")
	}
	if len(ep) > 100 {
		return errors.New("socket path too long")
	}
	return nil
}

// CurrentUserID returns the numeric uid as a string.
func CurrentUserID() (string, error) { return strconv.Itoa(os.Getuid()), nil }

// UserIDNamespace identifies the OS identity namespace for principals.
const UserIDNamespace = "unix.uid"

func restrictToOwner(dir string) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return err
	}
	if int(st.Uid) != os.Getuid() {
		return errors.New("directory not owned by current user")
	}
	return os.Chmod(dir, 0o700)
}

func lockFile(f *os.File) error {
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return ErrLocked
		}
		return err
	}
	return nil
}

func unlockFile(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_UN) }
