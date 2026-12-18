package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

func write(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultsValid(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.DBBusyTimeoutMS != 5000 || c.TransferLifetimeMinutes != 15 || c.IdempotencyRetentionHours != 24 {
		t.Fatalf("unexpected defaults %+v", c)
	}
}

func TestOverrides(t *testing.T) {
	dir := t.TempDir()
	p := write(t, `{"data_dir":`+jsonStr(dir)+`,"log_level":"debug","max_connections":8}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.DataDir != dir || c.LogLevel != "debug" || c.MaxConnections != 8 {
		t.Fatalf("%+v", c)
	}
}

func jsonStr(s string) string { return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"` }

func TestRejections(t *testing.T) {
	cases := map[string]string{
		"unknown key":  `{"no_such_key":1}`,
		"dup key":      `{"log_level":"info","log_level":"debug"}`,
		"bad level":    `{"log_level":"verbose"}`,
		"relative dir": `{"data_dir":"relative/path"}`,
		"busy range":   `{"db_busy_timeout_ms":10}`,
		"transfer":     `{"transfer_lifetime_minutes":0}`,
		"idempotency":  `{"idempotency_retention_hours":1}`,
		"bad endpoint": `{"endpoint":"tcp://127.0.0.1:80"}`,
		"dash http":    `{"dashboard":{"url":"http://insecure"}}`,
		"not json":     `{`,
	}
	for name, body := range cases {
		_, err := Load(write(t, body))
		if errs.CodeOf(err) != errs.ConfigInvalid {
			t.Errorf("%s: expected CONFIG.INVALID, got %v", name, err)
		}
	}
}

func TestMissingExplicitFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if errs.CodeOf(err) != errs.ConfigInvalid {
		t.Fatal(err)
	}
}
