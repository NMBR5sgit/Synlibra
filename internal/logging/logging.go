// Package logging configures structured JSON logging with a mandatory
// redaction policy (Core API spec §22, SECURITY.md §6).
package logging

import (
	"io"
	"log/slog"
	"os"
	"strings"
)

// Redacted replaces sensitive values.
const Redacted = "[REDACTED]"

// sensitiveKeys are attribute keys whose values are never logged. Matching is
// case-insensitive on the full key or a suffix after '.' / '_'.
var sensitiveKeys = []string{
	"params", "parameters", "content", "content_json", "payload", "prompt", "conversation",
	"secret", "password", "token", "credential", "credentials", "private_key", "privatekey",
	"api_key", "apikey", "data_base64", "evidence", "instruction", "instructions", "value",
	"authorization", "cookie", "seed",
}

// IsSensitiveKey reports whether a log attribute key must be redacted.
func IsSensitiveKey(k string) bool {
	k = strings.ToLower(k)
	for _, s := range sensitiveKeys {
		if k == s || strings.HasSuffix(k, "."+s) || strings.HasSuffix(k, "_"+s) {
			return true
		}
	}
	return false
}

func replace(groups []string, a slog.Attr) slog.Attr {
	if IsSensitiveKey(a.Key) {
		return slog.String(a.Key, Redacted)
	}
	return a
}

// ParseLevel maps a config level string to slog.Level (default info).
func ParseLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}

// New returns a JSON logger writing to w with redaction.
func New(w io.Writer, level string) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level:       ParseLevel(level),
		ReplaceAttr: replace,
	}))
}

// Open returns a logger for the configured destination: a file (appended,
// owner-only) or stderr when path is empty. The returned closer must be called.
func Open(path, level string) (*slog.Logger, io.Closer, error) {
	if path == "" {
		return New(os.Stderr, level), io.NopCloser(nil), nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return New(f, level), f, nil
}

// Discard returns a logger that drops everything (tests).
func Discard() *slog.Logger { return slog.New(slog.NewJSONHandler(io.Discard, nil)) }
