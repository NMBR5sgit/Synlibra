package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/core"
	"github.com/NMBR5sgit/Synlibra/internal/packages"
)

func TestTrustAndSigningKeyCommands(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if code, _, e := runCLI(t, "init", "-data-dir", dir); code != 0 {
		t.Fatalf("init: %s", e)
	}
	if code, _, _ := runCLI(t, "signing-key-show", "-data-dir", dir); code != 1 {
		t.Fatal("show without a key succeeded")
	}
	if code, _, _ := runCLI(t, "signing-key-create", "-data-dir", dir, "-key-id", "k1"); code != 2 {
		t.Fatal("create without publisher accepted")
	}
	code, m, e := runCLI(t, "signing-key-create", "-data-dir", dir, "-key-id", "k1", "-publisher-id", "example.publisher", "-publisher-name", "Example")
	if code != 0 || m["key_id"] != "k1" || m["public_key"] == nil {
		t.Fatalf("create: %d %v %s", code, m, e)
	}
	if _, err := os.Stat(filepath.Join(core.KeysDir(dir), packages.SigningKeyFile)); err != nil {
		t.Fatal(err)
	}
	if code, m, _ := runCLI(t, "signing-key-show", "-data-dir", dir); code != 0 || m["public_key"] == nil {
		t.Fatalf("show: %v", m)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if code, _, _ := runCLI(t, "trust-add", "-data-dir", dir, "-key-id", "k2", "-public-key", "@@@"); code != 2 {
		t.Fatal("bad base64 accepted")
	}
	code, m, e = runCLI(t, "trust-add", "-data-dir", dir, "-key-id", "k2", "-public-key", base64.StdEncoding.EncodeToString(pub), "-publisher-id", "other.publisher")
	if code != 0 || m["status"] != "trusted" {
		t.Fatalf("trust-add: %d %v %s", code, m, e)
	}
	code, m, _ = runCLI(t, "trust-list", "-data-dir", dir)
	if as, _ := m["trust_anchors"].([]any); code != 0 || len(as) != 2 {
		t.Fatalf("trust-list: %v", m)
	}
	if code, m, _ := runCLI(t, "trust-revoke", "-data-dir", dir, "-key-id", "k2"); code != 0 || m["anchors_revoked"] != float64(1) {
		t.Fatalf("revoke: %v", m)
	}
	if code, _, _ := runCLI(t, "trust-revoke", "-data-dir", dir, "-key-id", "k2"); code != 1 {
		t.Fatal("second revoke succeeded")
	}
	// Core loads the key, so signing is available to the person.
	if code, m, _ := runCLI(t, "check", "-data-dir", dir); code != 0 || m["status"] != "healthy" {
		t.Fatalf("check after key creation: %v", m)
	}
}

func TestAgentSetLevelCommand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if code, _, e := runCLI(t, "init", "-data-dir", dir); code != 0 {
		t.Fatalf("init: %s", e)
	}
	for _, args := range [][]string{
		{"agent-set-level", "-data-dir", dir},
		{"agent-set-level", "-data-dir", dir, "-instance", "nope", "-level", "2"},
		{"agent-set-level", "-data-dir", dir, "-instance", "01a28af0-5a0b-7000-bf6e-3f2aa3884810", "-level", "4"},
	} {
		if code, _, _ := runCLI(t, args...); code != 2 {
			t.Fatalf("%v accepted: %d", args, code)
		}
	}
	// A well-formed request for an instance that does not exist changes nothing.
	if code, _, _ := runCLI(t, "agent-set-level", "-data-dir", dir, "-instance", "01a28af0-5a0b-7000-bf6e-3f2aa3884810", "-level", "2"); code != 1 {
		t.Fatal("unknown instance accepted")
	}
}
