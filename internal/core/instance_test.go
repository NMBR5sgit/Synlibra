package core

import (
	"context"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/config"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

func testConfig(t *testing.T) config.Config {
	c := config.Defaults()
	c.DataDir = t.TempDir()
	return c
}

func TestInitReopenAndLock(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	if _, err := Open(ctx, cfg, OpenOptions{}); errs.CodeOf(err) != errs.DBNotInitialized {
		t.Fatalf("uninitialized open: %v", err)
	}
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	id := inst.Identity
	before, _ := inst.DB.Read().AuditEvents(ctx, storageFilter())
	if id.InstanceID == "" || id.OwnerPrincipalID == "" || id.MachineID == "" {
		t.Fatalf("%+v", id)
	}
	// Second process (simulated) cannot open the same directory.
	if _, err := Open(ctx, cfg, OpenOptions{}); errs.CodeOf(err) != errs.DBLocked {
		t.Fatalf("expected lock error, got %v", err)
	}
	inst.Close()
	inst2, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst2.Close()
	if inst2.Identity != id {
		t.Fatalf("identity changed on reopen: %+v vs %+v", inst2.Identity, id)
	}
	evs, _ := inst2.DB.Read().AuditEvents(ctx, (storageFilter()))
	inits := 0
	for _, e := range evs {
		if e.EventType == "core.initialized" {
			inits++
		}
	}
	if inits != 1 || evs[0].EventType != "core.initialized" {
		t.Fatalf("expected exactly one init event first, got %d", inits)
	}
	// Reopening must not re-run any bootstrap step (including the one-time
	// owner baseline grants).
	if len(evs) != len(before) {
		t.Fatalf("reopen appended audit events: %d -> %d", len(before), len(evs))
	}
}
