package core

import (
	"context"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

func TestOwnerAuthorityAndDenialAudit(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	q := inst.DB.Read()
	// The owner holds a system-sourced global baseline for every permission.
	gs, err := q.ListGrants(ctx, storage.GrantFilter{PrincipalIDs: []string{inst.Identity.OwnerPrincipalID}})
	if err != nil || len(gs) != len(authorization.Names()) {
		t.Fatalf("owner grants: %d of %d (%v)", len(gs), len(authorization.Names()), err)
	}
	d := inst.Authz.Authorize(ctx, q, inst.OwnerSubject(), authorization.Request{Permission: "resource.list",
		Scope: authorization.Scope{Type: authorization.ScopeMachine, ID: inst.Identity.MachineID}})
	if !d.Allowed() {
		t.Fatalf("owner baseline: %+v", d)
	}
	// A denial raised while this goroutine holds the single writer
	// connection must not deadlock (the auditor is asynchronous).
	done := make(chan error, 1)
	go func() {
		done <- inst.DB.WithTx(ctx, func(tx *storage.Tx) error {
			_, err := inst.Authz.Grant(ctx, tx, inst.OwnerSubject(), authorization.GrantSpec{PrincipalID: inst.Identity.OwnerPrincipalID,
				Permission: "resource.list", Scope: authorization.Scope{Type: authorization.ScopeMachine, ID: inst.Identity.MachineID}}, "")
			return err
		})
	}()
	select {
	case err := <-done:
		if errs.CodeOf(err) != errs.PermissionDenied {
			t.Fatalf("self-delegation: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("denial audit deadlocked the writer")
	}
	if _, err := inst.Authz.Require(ctx, q, authorization.Subject{PrincipalID: ids.New(), MachineID: inst.Identity.MachineID},
		authorization.Request{Permission: "audit.read", Scope: authorization.Scope{Type: authorization.ScopeGlobal}}); errs.CodeOf(err) != errs.APIAuthenticationFailed {
		t.Fatalf("spoofed principal: %v", err)
	}
	inst.audit.close() // flush; Close below is then a no-op for the auditor
	if w, dr := inst.AuditStats(); w != 2 || dr != 0 {
		t.Fatalf("denial audit written=%d dropped=%d", w, dr)
	}
	inst.Close()
	inst, err = Open(ctx, cfg, OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	evs, err := inst.DB.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 100, EventTypes: []string{authorization.EventDenied}})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("want 2 denial audit records, got %d", len(evs))
	}
	for _, e := range evs {
		if e.Result != "denied" || e.ReasonCode == nil {
			t.Fatalf("denial record %+v", e)
		}
	}
	if n, err := inst.DB.Read().VerifyAuditChain(ctx); err != nil || n != 0 {
		t.Fatalf("audit chain broken at %d (%v)", n, err)
	}
	if inst.Health.State != storage.HealthOK {
		t.Fatalf("health after authz activity: %+v", inst.Health)
	}
}
