package storage

import (
	"context"
	"strings"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
)

func seedPrincipal(t *testing.T, d *DB, typ string) string {
	t.Helper()
	id := ids.New()
	err := d.WithTx(context.Background(), func(tx *Tx) error {
		return tx.InsertPrincipal(context.Background(), &Principal{ID: id, Type: typ, DisplayName: typ, Status: "active"})
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newRev(resID string, seq int64, parent *string, by string) *Revision {
	content := `{"a":1}`
	return &Revision{ID: ids.New(), ResourceID: resID, Sequence: seq, ParentRevisionID: parent, SchemaVersion: "1.0.0",
		ResourceVersion: "1.0.0", ContentFormat: "json", ContentJSON: &content, ContentHash: strings.Repeat("a", 64),
		ContentSize: int64(len(content)), RetrievalJSON: `{"tier":2}`, CreatedBy: by, ChangeReason: "test", ValidationStatus: "valid"}
}

func createResource(t *testing.T, d *DB, owner, typ string) (string, string) {
	t.Helper()
	ctx := context.Background()
	rid := ids.New()
	var revID string
	err := d.WithTx(ctx, func(tx *Tx) error {
		if err := tx.InsertResource(ctx, &Resource{ID: rid, Type: typ, OwnerPrincipalID: owner, Scope: "personal",
			LifecycleState: "draft", TrustLevel: "locally_trusted", CreatedBy: owner, UpdatedBy: owner}); err != nil {
			return err
		}
		v := newRev(rid, 1, nil, owner)
		revID = v.ID
		if err := tx.InsertRevision(ctx, v); err != nil {
			return err
		}
		if err := tx.SetCurrentRevision(ctx, rid, v.ID, nil, owner); err != nil {
			return err
		}
		if err := tx.SetLifecycleState(ctx, rid, "active", nil, owner); err != nil {
			return err
		}
		return tx.UpsertIndex(ctx, &IndexEntry{ResourceID: rid, RevisionID: v.ID, Name: "Rule " + rid, NameFold: "rule " + rid,
			Tags: []string{"go"}, Tier: 2, Priority: 500, ContentSize: v.ContentSize, Terms: []string{"deploy", "release", "deploy"}})
	})
	if err != nil {
		t.Fatal(err)
	}
	return rid, revID
}

func TestResourceLifecycleAndRevisions(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	owner := seedPrincipal(t, d, "local_user")
	rid, rev1 := createResource(t, d, owner, "standing_rule")

	// Optimistic concurrency: stale expected revision conflicts.
	err := d.WithTx(ctx, func(tx *Tx) error {
		v := newRev(rid, 2, &rev1, owner)
		if err := tx.InsertRevision(ctx, v); err != nil {
			return err
		}
		stale := ids.New()
		return tx.SetCurrentRevision(ctx, rid, v.ID, &stale, owner)
	})
	if errs.CodeOf(err) != errs.ResourceRevisionConflict {
		t.Fatalf("got %v", err)
	}
	// Duplicate sequence conflicts.
	err = d.WithTx(ctx, func(tx *Tx) error { return tx.InsertRevision(ctx, newRev(rid, 1, nil, owner)) })
	if errs.CodeOf(err) != errs.ResourceRevisionConflict {
		t.Fatalf("got %v", err)
	}
	// Revisions are immutable and undeletable; resources are tombstoned.
	for _, q := range []string{"UPDATE resource_revisions SET change_reason='x'", "DELETE FROM resource_revisions", "DELETE FROM resources"} {
		if _, err := d.w.Exec(q); err == nil {
			t.Errorf("%s allowed", q)
		}
	}
	// Current revision must belong to the same resource (composite FK).
	other, _ := createResource(t, d, owner, "standing_rule")
	err = d.WithTx(ctx, func(tx *Tx) error { return tx.SetCurrentRevision(ctx, other, rev1, nil, owner) })
	if err == nil {
		t.Fatal("expected failure")
	}
	_, err = d.w.Exec("UPDATE resources SET current_revision_id = ? WHERE id = ?", rev1, other)
	if err == nil {
		t.Fatal("cross-resource current revision accepted")
	}
	// Tombstone.
	if err := d.WithTx(ctx, func(tx *Tx) error { return tx.SetLifecycleState(ctx, rid, "deleted", &rev1, owner) }); err != nil {
		t.Fatal(err)
	}
	r, _ := d.Read().GetResource(ctx, rid)
	if r.LifecycleState != "deleted" || r.DeletedAt == nil {
		t.Fatalf("%+v", r)
	}
}

func TestActiveRequiresRevision(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	owner := seedPrincipal(t, d, "local_user")
	err := d.WithTx(ctx, func(tx *Tx) error {
		rid := ids.New()
		if err := tx.InsertResource(ctx, &Resource{ID: rid, Type: "note", OwnerPrincipalID: owner, Scope: "personal",
			LifecycleState: "draft", TrustLevel: "untrusted", CreatedBy: owner, UpdatedBy: owner}); err != nil {
			return err
		}
		return tx.SetLifecycleState(ctx, rid, "active", nil, owner)
	})
	if err == nil {
		t.Fatal("active without revision accepted")
	}
}

func TestIndexAndTermLookup(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	owner := seedPrincipal(t, d, "local_user")
	a, _ := createResource(t, d, owner, "standing_rule")
	b, _ := createResource(t, d, owner, "standing_rule")
	m, err := d.Read().ResourcesMatchingTerms(ctx, []string{"deploy", "nothing"})
	if err != nil || len(m) != 2 || len(m[a]) != 1 || m[b][0] != "deploy" {
		t.Fatalf("%v %v", m, err)
	}
	c, err := d.Read().ListCandidates(ctx, ListFilter{Tier: 2, TagsAll: []string{"go"}, LifecycleStates: []string{"active"}, Limit: 1})
	if err != nil || len(c) != 1 {
		t.Fatalf("%v %v", c, err)
	}
	next, _ := d.Read().ListCandidates(ctx, ListFilter{Tier: 2, AfterName: c[0].Index.NameFold, AfterID: c[0].Resource.ID, Limit: 10})
	if len(next) != 1 || next[0].Resource.ID == c[0].Resource.ID {
		t.Fatalf("keyset pagination broken: %v", next)
	}
	if none, _ := d.Read().ListCandidates(ctx, ListFilter{Tier: 1}); len(none) != 0 {
		t.Fatal("tier filter broken")
	}
}

func TestCollectionCycleAndDependencies(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	owner := seedPrincipal(t, d, "local_user")
	c1, _ := createResource(t, d, owner, "collection")
	c2, _ := createResource(t, d, owner, "collection")
	leaf, leafRev := createResource(t, d, owner, "standing_rule")
	if err := d.WithTx(ctx, func(tx *Tx) error { return tx.ReplaceCollectionMembers(ctx, c1, []string{c2, leaf}, nil) }); err != nil {
		t.Fatal(err)
	}
	err := d.WithTx(ctx, func(tx *Tx) error { return tx.ReplaceCollectionMembers(ctx, c2, []string{c1}, nil) })
	if errs.CodeOf(err) != errs.ResourceDependencyCycle {
		t.Fatalf("got %v", err)
	}
	err = d.WithTx(ctx, func(tx *Tx) error { return tx.ReplaceCollectionMembers(ctx, leaf, []string{c1}, nil) })
	if err == nil {
		t.Fatal("non-collection accepted members")
	}
	if ms, _ := d.Read().CollectionMembers(ctx, c1); len(ms) != 2 || ms[0] != c2 {
		t.Fatalf("%v", ms)
	}
	missing := ids.New()
	err = d.WithTx(ctx, func(tx *Tx) error {
		return tx.InsertDependencies(ctx, []Dependency{{RevisionID: leafRev, ResourceID: leaf, TargetResourceID: missing, Type: "required", VersionConstraint: "^1.0.0"}})
	})
	if err != nil {
		t.Fatal(err)
	}
	if deps, _ := d.Read().CurrentDependents(ctx, missing); len(deps) != 1 || deps[0] != leaf {
		t.Fatalf("%v", deps)
	}
}

func TestMembershipCycleAndSystemPrincipal(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	sys := seedPrincipal(t, d, "system")
	g1 := seedPrincipal(t, d, "group")
	g2 := seedPrincipal(t, d, "group")
	u := seedPrincipal(t, d, "local_user")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(d.WithTx(ctx, func(tx *Tx) error { return tx.AddMembership(ctx, g1, g2, sys) }))
	must(d.WithTx(ctx, func(tx *Tx) error { return tx.AddMembership(ctx, g2, u, sys) }))
	if err := d.WithTx(ctx, func(tx *Tx) error { return tx.AddMembership(ctx, g2, g1, sys) }); err == nil {
		t.Fatal("cycle accepted")
	}
	if err := d.WithTx(ctx, func(tx *Tx) error { return tx.AddMembership(ctx, u, g1, sys) }); err == nil {
		t.Fatal("non-group parent accepted")
	}
	gs, _ := d.Read().GroupsOf(ctx, u)
	if len(gs) != 2 {
		t.Fatalf("transitive groups %v", gs)
	}
	if _, err := d.w.Exec("DELETE FROM principals WHERE id = ?", sys); err == nil {
		t.Fatal("system principal deleted")
	}
}

// Sub-departments: g1 (department) contains g2 (sub-department) contains u.
// A disabled sub-department cuts the chain: its members must not inherit the
// parent department's membership through it.
func TestDisabledGroupCutsTransitiveMembership(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	sys := seedPrincipal(t, d, "system")
	dept := seedPrincipal(t, d, "group")
	sub := seedPrincipal(t, d, "group")
	u := seedPrincipal(t, d, "local_user")
	for _, m := range [][2]string{{dept, sub}, {sub, u}} {
		if err := d.WithTx(ctx, func(tx *Tx) error { return tx.AddMembership(ctx, m[0], m[1], sys) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.WithTx(ctx, func(tx *Tx) error { return tx.SetPrincipalStatus(ctx, sub, "disabled") }); err != nil {
		t.Fatal(err)
	}
	gs, err := d.Read().GroupsOf(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	if len(gs) != 0 {
		t.Fatalf("membership inherited through disabled group: %v", gs)
	}
	// Re-enabled, the chain is whole again.
	if err := d.WithTx(ctx, func(tx *Tx) error { return tx.SetPrincipalStatus(ctx, sub, "active") }); err != nil {
		t.Fatal(err)
	}
	if gs, _ := d.Read().GroupsOf(ctx, u); len(gs) != 2 {
		t.Fatalf("re-enabled chain %v", gs)
	}
}

func TestBlobRecordsAndGC(t *testing.T) {
	d, _ := openTemp(t)
	ctx := context.Background()
	sha := strings.Repeat("b", 64)
	if err := d.WithTx(ctx, func(tx *Tx) error { return tx.UpsertBlob(ctx, sha, 10, "application/octet-stream") }); err != nil {
		t.Fatal(err)
	}
	// Deleting an available blob row is a no-op.
	d.WithTx(ctx, func(tx *Tx) error { return tx.DeleteBlobRecord(ctx, sha) })
	if b, _ := d.Read().GetBlob(ctx, sha); b == nil {
		t.Fatal("available blob removed")
	}
	d.WithTx(ctx, func(tx *Tx) error {
		if err := tx.SetBlobState(ctx, sha, "pending_delete"); err != nil {
			return err
		}
		return tx.DeleteBlobRecord(ctx, sha)
	})
	if b, _ := d.Read().GetBlob(ctx, sha); b != nil {
		t.Fatal("pending_delete blob not removed")
	}
}
