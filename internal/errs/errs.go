// Package errs defines Synlibra's stable error registry and typed error value.
//
// Every error that can cross the API boundary carries a registered Code. The
// Message is safe for client display; internal causes (SQL errors, paths) are
// kept in the unexported cause and are never serialized.
package errs

import (
	"errors"
	"fmt"
)

// Code is a stable, registered error identifier (e.g. "CORE.PERMISSION.DENIED").
type Code string

// E is the typed Synlibra error.
type E struct {
	Code      Code
	Message   string
	Retryable bool
	Details   map[string]any
	cause     error
}

func (e *E) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap exposes the internal cause for errors.Is/As within the process.
func (e *E) Unwrap() error { return e.cause }

// Is matches another *E by code, so errors.Is(err, errs.New(code, "")) works.
func (e *E) Is(target error) bool {
	var t *E
	if errors.As(target, &t) {
		return t.Code == e.Code
	}
	return false
}

// New creates an error with the registry's default retryability.
func New(code Code, msg string) *E {
	def := Lookup(code)
	if msg == "" {
		msg = def.Meaning
	}
	return &E{Code: code, Message: msg, Retryable: def.Retryable}
}

// Newf creates an error with a formatted safe message.
func Newf(code Code, format string, a ...any) *E {
	return New(code, fmt.Sprintf(format, a...))
}

// Wrap creates an error that retains an internal cause (never serialized).
func Wrap(code Code, msg string, cause error) *E {
	e := New(code, msg)
	e.cause = cause
	return e
}

// WithDetails returns e with details attached (details must be client-safe).
func (e *E) WithDetails(d map[string]any) *E {
	e.Details = d
	return e
}

// WithRetryable overrides retryability (for "Conditional" registry entries).
func (e *E) WithRetryable(r bool) *E {
	e.Retryable = r
	return e
}

// As extracts a *E from err. Unknown errors become CORE.SYSTEM.INTERNAL with a
// generic message so internal details never leak.
func As(err error) *E {
	if err == nil {
		return nil
	}
	var e *E
	if errors.As(err, &e) {
		return e
	}
	return Wrap(SystemInternal, "", err)
}

// CodeOf returns the registered code of err, or "" when err is nil.
func CodeOf(err error) Code {
	if err == nil {
		return ""
	}
	return As(err).Code
}
