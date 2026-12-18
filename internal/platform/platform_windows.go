//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// PipePrefix is the required prefix for Windows named-pipe endpoints.
const PipePrefix = `\\.\pipe\`

// DefaultDataDir returns %LOCALAPPDATA%\Synlibra\data.
func DefaultDataDir() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		if h, err := os.UserHomeDir(); err == nil {
			base = filepath.Join(h, "AppData", "Local")
		}
	}
	return filepath.Join(base, "Synlibra", "data")
}

// DefaultEndpoint returns the Core API spec §2.2 Windows endpoint.
func DefaultEndpoint() string { return PipePrefix + "synlibra-core-v1" }

// ValidateEndpoint accepts only local named pipes with a safe name.
func ValidateEndpoint(ep string) error {
	if !strings.HasPrefix(ep, PipePrefix) {
		return fmt.Errorf("must start with %s", PipePrefix)
	}
	name := ep[len(PipePrefix):]
	if name == "" || len(name) > 200 {
		return errors.New("invalid pipe name length")
	}
	for _, r := range name {
		if !(r == '-' || r == '_' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return errors.New("pipe name may contain only letters, digits, '-', '_' and '.'")
		}
	}
	return nil
}

// CurrentUserID returns the current process token's user SID string.
func CurrentUserID() (string, error) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// UserIDNamespace identifies the OS identity namespace for principals.
const UserIDNamespace = "windows.sid"

func restrictToOwner(dir string) error {
	sid, err := CurrentUserID()
	if err != nil {
		return err
	}
	// Protected DACL: full control for the owner user and LocalSystem only,
	// inherited by children (OI/CI).
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)", sid))
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func lockFile(f *os.File) error {
	ol := new(windows.Overlapped)
	err := windows.LockFileEx(windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol)
	if err != nil {
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_IO_PENDING) {
			return ErrLocked
		}
		return err
	}
	return nil
}

func unlockFile(f *os.File) error {
	ol := new(windows.Overlapped)
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
