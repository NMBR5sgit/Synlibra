package logging

import (
	"bytes"
	"strings"
	"testing"
)

func TestRedaction(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "debug")
	l.Info("req", "method", "resource.get", "params", map[string]any{"x": "SECRETPARAM"},
		"api_key", "sk-123SECRET", "request_id", "abc", "resource.content", "TOPSECRETCONTENT",
		"user_password", "hunter2")
	out := buf.String()
	for _, leak := range []string{"SECRETPARAM", "sk-123SECRET", "TOPSECRETCONTENT", "hunter2"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, "resource.get") || !strings.Contains(out, `"request_id":"abc"`) {
		t.Errorf("non-sensitive fields missing: %s", out)
	}
}

func TestLevels(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "warn")
	l.Info("hidden")
	l.Warn("shown")
	if strings.Contains(buf.String(), "hidden") || !strings.Contains(buf.String(), "shown") {
		t.Fatal(buf.String())
	}
}

func TestSensitiveKey(t *testing.T) {
	for _, k := range []string{"Params", "x.token", "machine_private_key", "evidence"} {
		if !IsSensitiveKey(k) {
			t.Errorf("%s should be sensitive", k)
		}
	}
	for _, k := range []string{"method", "request_id", "duration_ms", "code"} {
		if IsSensitiveKey(k) {
			t.Errorf("%s should not be sensitive", k)
		}
	}
}
