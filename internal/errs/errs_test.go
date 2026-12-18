package errs

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestRegistryComplete(t *testing.T) {
	for _, d := range All() {
		if !strings.HasPrefix(string(d.Code), "CORE.") || strings.Count(string(d.Code), ".") != 2 {
			t.Errorf("code %q does not follow CORE.<AREA>.<NAME>", d.Code)
		}
		if d.Meaning == "" {
			t.Errorf("code %q has no meaning", d.Code)
		}
	}
	if Lookup(APIBusy).Retryable != true || Lookup(PermissionDenied).Retryable != false {
		t.Error("retryable flags wrong")
	}
}

func TestWrapHidesCause(t *testing.T) {
	cause := fmt.Errorf("sqlite: no such table resources at C:\\secret\\path")
	e := Wrap(DBIOFailure, "", cause)
	if strings.Contains(e.Message, "secret") {
		t.Fatal("cause leaked into message")
	}
	if !errors.Is(e, cause) {
		t.Fatal("cause not unwrappable in-process")
	}
}

func TestAsUnknownBecomesInternal(t *testing.T) {
	e := As(errors.New("boom: /home/x/.ssh/id"))
	if e.Code != SystemInternal || strings.Contains(e.Message, "ssh") {
		t.Fatalf("unexpected: %+v", e)
	}
	if As(nil) != nil {
		t.Fatal("nil not preserved")
	}
}

func TestIsByCode(t *testing.T) {
	err := fmt.Errorf("ctx: %w", New(ResourceRevisionConflict, "x"))
	if !errors.Is(err, New(ResourceRevisionConflict, "")) {
		t.Fatal("errors.Is by code failed")
	}
	if CodeOf(err) != ResourceRevisionConflict {
		t.Fatal("CodeOf failed")
	}
}
