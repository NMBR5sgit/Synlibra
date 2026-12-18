// Package clock provides Synlibra's time conventions: UTC, RFC 3339 with
// millisecond precision ("2026-12-12T12:00:00.000Z"), and an injectable clock.
package clock

import (
	"sync"
	"time"
)

// Layout is the canonical timestamp layout.
const Layout = "2006-01-02T15:04:05.000Z"

// Clock supplies the current time.
type Clock interface{ Now() time.Time }

// System is the real clock.
type System struct{}

// Now returns the current UTC time truncated to milliseconds.
func (System) Now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// Fake is a manually-advanced clock for tests.
type Fake struct {
	mu sync.Mutex
	t  time.Time
}

// NewFake returns a fake clock at t.
func NewFake(t time.Time) *Fake { return &Fake{t: t.UTC().Truncate(time.Millisecond)} }

// Now returns the fake time.
func (f *Fake) Now() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.t }

// Advance moves the fake clock forward.
func (f *Fake) Advance(d time.Duration) { f.mu.Lock(); f.t = f.t.Add(d); f.mu.Unlock() }

// Set sets the fake time.
func (f *Fake) Set(t time.Time) { f.mu.Lock(); f.t = t.UTC().Truncate(time.Millisecond); f.mu.Unlock() }

// Format renders t in the canonical layout.
func Format(t time.Time) string { return t.UTC().Truncate(time.Millisecond).Format(Layout) }

// Parse accepts RFC 3339 timestamps and returns UTC. Synlibra emits only
// Layout, but accepts any valid RFC 3339 input with an explicit offset.
func Parse(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// ParseStrict accepts only the canonical layout.
func ParseStrict(s string) (time.Time, error) {
	return time.Parse(Layout, s)
}
