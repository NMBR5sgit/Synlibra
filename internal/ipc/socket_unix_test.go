//go:build !windows

package ipc

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSocketPermissions(t *testing.T) {
	ep := testEndpoint(t)
	l, err := Listen(ListenConfig{Endpoint: ep, AllowedUserIDs: []string{me(t)}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fi, err := os.Stat(ep)
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket mode %v %v", fi.Mode(), err)
	}
	di, err := os.Stat(filepath.Dir(ep))
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v %v", di.Mode(), err)
	}
}

func TestSocketRefusesUnsafePaths(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "syn")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	// Symlinked socket directory.
	real := filepath.Join(base, "real")
	os.Mkdir(real, 0o700)
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(ListenConfig{Endpoint: filepath.Join(link, "c.sock"), AllowedUserIDs: []string{me(t)}}); err == nil {
		t.Fatal("symlinked socket directory accepted")
	}
	// A regular file at the endpoint is never deleted.
	f := filepath.Join(real, "c.sock")
	os.WriteFile(f, []byte("keep"), 0o600)
	if _, err := Listen(ListenConfig{Endpoint: f, AllowedUserIDs: []string{me(t)}}); !errors.Is(err, ErrEndpointInUse) {
		t.Fatalf("regular file at endpoint: %v", err)
	}
	if b, _ := os.ReadFile(f); string(b) != "keep" {
		t.Fatal("file at endpoint was modified")
	}
	// A stale socket (no listener) is replaced.
	stale := filepath.Join(real, "s.sock")
	l, err := Listen(ListenConfig{Endpoint: stale, AllowedUserIDs: []string{me(t)}})
	if err != nil {
		t.Fatal(err)
	}
	l.(*sockListener).l.SetUnlinkOnClose(false)
	l.Close()
	l2, err := Listen(ListenConfig{Endpoint: stale, AllowedUserIDs: []string{me(t)}})
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	l2.Close()
}
