package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
)

func runCLI(t *testing.T, args ...string) (int, map[string]any, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	var m map[string]any
	_ = json.Unmarshal(out.Bytes(), &m)
	return code, m, errb.String()
}

func TestCLILifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if code, m, _ := runCLI(t, "version"); code != 0 || m["version"] == nil {
		t.Fatalf("version: %d %v", code, m)
	}
	if code, _, e := runCLI(t, "check", "-data-dir", dir); code != 1 || !strings.Contains(e, "CORE.DB.NOT_INITIALIZED") {
		t.Fatalf("check before init: %d %s", code, e)
	}
	if code, m, e := runCLI(t, "init", "-data-dir", dir); code != 0 || m["status"] != "initialized" {
		t.Fatalf("init: %d %v %s", code, m, e)
	}
	if code, m, e := runCLI(t, "check", "-data-dir", dir); code != 0 || m["status"] != "healthy" {
		t.Fatalf("check: %d %v %s", code, m, e)
	}
	if code, m, e := runCLI(t, "gc", "-data-dir", dir, "-dry-run"); code != 0 || m["status"] != "ok" {
		t.Fatalf("gc: %d %v %s", code, m, e)
	}
	bk := filepath.Join(t.TempDir(), "bk")
	if code, m, e := runCLI(t, "backup", "-data-dir", dir, "-dir", bk); code != 0 || m["status"] != "created" {
		t.Fatalf("backup: %d %v %s", code, m, e)
	}
	if code, m, e := runCLI(t, "verify-backup", "-dir", bk); code != 0 || m["status"] != "valid" {
		t.Fatalf("verify-backup: %d %v %s", code, m, e)
	}
	if code, _, _ := runCLI(t, "backup", "-data-dir", dir); code != 2 {
		t.Fatal("backup without -dir accepted")
	}
	if code, _, _ := runCLI(t, "bogus"); code != 2 {
		t.Fatal("unknown command accepted")
	}
	if code, _, e := runCLI(t, "check", "-data-dir", "relative"); code != 1 || !strings.Contains(e, "CORE.CONFIG.INVALID") {
		t.Fatalf("relative dir: %d %s", code, e)
	}
}

// TestSmokeBinary builds the real binary, initializes a data directory, starts
// serve, verifies the data directory is locked, and stops the process.
func TestSmokeBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "synlibra-core")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	dir := filepath.Join(tmp, "data")
	if out, err := exec.Command(bin, "init", "-data-dir", dir).CombinedOutput(); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	ep := smokeEndpoint(t)
	srv := exec.Command(bin, "serve", "-data-dir", dir, "-endpoint", ep)
	srvErr := &syncBuffer{}
	srv.Stderr = srvErr
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(srvErr.String(), "api listening") {
		if time.Now().After(deadline) {
			t.Fatalf("serve did not start: %s", srvErr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Real API round trip against the real binary: hello + health.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := protocol.Connect(ctx, ep, "smoke-test", "1.0.0")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	var h map[string]any
	if err := c.Call(ctx, "system.health", nil, map[string]any{}, &h); err != nil || h["status"] != "healthy" {
		t.Fatalf("health: %v %v", h, err)
	}
	c.Close()
	// A second Core on the same endpoint (different data dir) must refuse to start.
	dir2 := filepath.Join(tmp, "data2")
	if out, err := exec.Command(bin, "init", "-data-dir", dir2).CombinedOutput(); err != nil {
		t.Fatalf("init2: %v\n%s", err, out)
	}
	if out, err := exec.Command(bin, "serve", "-data-dir", dir2, "-endpoint", ep).CombinedOutput(); err == nil || !strings.Contains(string(out), "CORE.SYSTEM.ENDPOINT_IN_USE") {
		t.Fatalf("endpoint squatting not refused: %v %s", err, out)
	}
	out, err := exec.Command(bin, "check", "-data-dir", dir).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "CORE.DB.LOCKED") {
		t.Fatalf("second process not locked out: %v %s", err, out)
	}
	if err := srv.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	srv.Wait()
	// After an unclean stop the data directory must still be valid.
	if out, err := exec.Command(bin, "check", "-data-dir", dir).CombinedOutput(); err != nil {
		t.Fatalf("check after kill: %v %s", err, out)
	}
	_ = os.RemoveAll(dir)
}

// syncBuffer is a goroutine-safe buffer: exec copies child stderr into it
// while the test polls it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func smokeEndpoint(t *testing.T) string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\synlibra-smoke-` + ids.New()
	}
	d, err := os.MkdirTemp("/tmp", "syn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return filepath.Join(d, "run", "core.sock")
}
