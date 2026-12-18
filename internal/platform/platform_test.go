package platform

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLockExclusive(t *testing.T) {
	dir := t.TempDir()
	l1, err := AcquireLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireLock(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock: %v", err)
	}
	if err := l1.Release(); err != nil {
		t.Fatal(err)
	}
	l2, err := AcquireLock(dir)
	if err != nil {
		t.Fatalf("relock after release: %v", err)
	}
	l2.Release()
}

func TestEnsurePrivateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, nil, 0o600)
	if err := EnsurePrivateDir(f); err == nil {
		t.Fatal("file accepted as directory")
	}
}

func TestDefaultsAndEndpoint(t *testing.T) {
	if !filepath.IsAbs(DefaultDataDir()) {
		t.Fatal(DefaultDataDir())
	}
	if err := ValidateEndpoint(DefaultEndpoint()); err != nil {
		t.Fatal(err)
	}
	if ValidateEndpoint("tcp://127.0.0.1:1") == nil {
		t.Fatal("tcp endpoint accepted")
	}
	if id, err := CurrentUserID(); err != nil || id == "" {
		t.Fatal(err)
	}
}
