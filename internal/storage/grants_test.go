package storage

import (
	"context"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
)

func TestGrantsImmutableRevocableCascade(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	admin := seedPrincipal(t, d, "local_user")
	agent := seedPrincipal(t, d, "agent")
	root := &Grant{ID: ids.New(), PrincipalID: admin, Permission: "grant.manage", ScopeType: "global", GrantSource: "system"}
	child := &Grant{ID: ids.New(), PrincipalID: agent, Permission: "resource.read", ScopeType: "global", GrantSource: "local", GrantedBy: &admin, AuthorityGrantID: &root.ID}
	grand := &Grant{ID: ids.New(), PrincipalID: agent, Permission: "resource.list", ScopeType: "global", GrantSource: "local", GrantedBy: &admin, AuthorityGrantID: &child.ID}
	if err := d.WithTx(ctx, func(tx *Tx) error {
		for _, g := range []*Grant{root, child, grand} {
			if err := tx.InsertGrant(ctx, g); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Resource-scoped grant needs resource_id.
	bad := &Grant{ID: ids.New(), PrincipalID: agent, Permission: "resource.read", ScopeType: "resource", GrantSource: "local"}
	if err := d.WithTx(ctx, func(tx *Tx) error { return tx.InsertGrant(ctx, bad) }); err == nil {
		t.Fatal("resource grant without resource accepted")
	}
	if _, err := d.w.Exec("UPDATE permission_grants SET permission = 'x.y' WHERE id = ?", child.ID); err == nil {
		t.Fatal("grant mutated")
	}
	if _, err := d.w.Exec("DELETE FROM permission_grants"); err == nil {
		t.Fatal("grant deleted")
	}
	var revoked []string
	if err := d.WithTx(ctx, func(tx *Tx) error {
		ok, err := tx.RevokeGrant(ctx, root.ID, admin, "test")
		if err != nil || !ok {
			return errs.New(errs.SystemInternal, "revoke failed")
		}
		revoked, err = tx.RevokeDependentGrants(ctx, root.ID, admin)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(revoked) != 2 {
		t.Fatalf("cascade revoked %v", revoked)
	}
	// Revoked grant cannot be un-revoked.
	if _, err := d.w.Exec("UPDATE permission_grants SET revoked_at = NULL WHERE id = ?", root.ID); err == nil {
		t.Fatal("un-revoke allowed")
	}
	live, _ := d.Read().ListGrants(ctx, GrantFilter{PrincipalIDs: []string{admin, agent}})
	if len(live) != 0 {
		t.Fatalf("live grants %d", len(live))
	}
	all, _ := d.Read().ListGrants(ctx, GrantFilter{PrincipalIDs: []string{agent}, IncludeRevoked: true})
	if len(all) != 2 {
		t.Fatalf("history %d", len(all))
	}
}

func TestPolicyStateNoRollback(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	put := func(seq int64) error {
		return d.WithTx(ctx, func(tx *Tx) error { return tx.PutPolicyState(ctx, &PolicyState{ActiveSequence: seq}) })
	}
	if err := put(5); err != nil {
		t.Fatal(err)
	}
	if err := put(7); err != nil {
		t.Fatal(err)
	}
	if err := put(6); errs.CodeOf(err) != errs.PolicyRollbackRejected {
		t.Fatalf("got %v", err)
	}
	p, _ := d.Read().GetPolicyState(ctx)
	if p.ActiveSequence != 7 {
		t.Fatal(p.ActiveSequence)
	}
}
