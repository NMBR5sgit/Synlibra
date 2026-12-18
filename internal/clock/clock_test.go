package clock

import (
	"testing"
	"time"
)

func TestFormatCanonical(t *testing.T) {
	tm := time.Date(2026, 12, 12, 12, 0, 0, 123456789, time.FixedZone("X", 3600))
	if got := Format(tm); got != "2026-12-12T11:00:00.123Z" {
		t.Fatalf("got %s", got)
	}
}

func TestParse(t *testing.T) {
	tm, err := Parse("2026-12-12T13:00:00.000+01:00")
	if err != nil || Format(tm) != "2026-12-12T12:00:00.000Z" {
		t.Fatalf("got %v %v", tm, err)
	}
	if _, err := ParseStrict("2026-12-12T12:00:00Z"); err == nil {
		t.Fatal("strict accepted non-ms layout")
	}
	if _, err := Parse("not a time"); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestFake(t *testing.T) {
	f := NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	f.Advance(90 * time.Second)
	if Format(f.Now()) != "2026-01-01T00:01:30.000Z" {
		t.Fatal(Format(f.Now()))
	}
}
