package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
)

func TestCollectBlobs(t *testing.T) {
	ctx := context.Background()
	fc := clock.NewFake(time.Now())
	p := filepath.Join(t.TempDir(), "core.db")
	d, err := Open(ctx, p, Options{Create: true, Clock: fc})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	store, _ := blobs.Open(filepath.Join(filepath.Dir(p), "blobs"))
	owner := seedPrincipal(t, d, "local_user")
	kept := blobResource(t, d, store, owner, []byte("referenced"))
	dead, _ := store.PutBytes([]byte("unreferenced"))
	revived, _ := store.PutBytes([]byte("revived later"))
	for _, s := range []string{dead, revived} {
		if err := d.WithTx(ctx, func(tx *Tx) error { return tx.UpsertBlob(ctx, s, 12, "text/plain") }); err != nil {
			t.Fatal(err)
		}
	}
	orphan, _ := store.PutBytes([]byte("no record"))

	// Nothing young is ever collected.
	rep, err := d.CollectBlobs(ctx, store, 0, false)
	if err != nil || len(rep.Marked)+len(rep.Removed)+len(rep.OrphanFilesRemoved) != 0 || !store.Exists(orphan) {
		t.Fatalf("young: %+v %v", rep, err)
	}
	// File mtimes are real time; age them for the orphan check.
	fc.Advance(time.Hour)
	old := time.Now().Add(-time.Hour)
	op, _ := store.Path(orphan)
	os.Chtimes(op, old, old)

	rep, err = d.CollectBlobs(ctx, store, 0, true)
	if err != nil || !rep.DryRun || len(rep.Marked) != 2 || len(rep.OrphanFilesRemoved) != 1 || !store.Exists(orphan) {
		t.Fatalf("dry run: %+v %v", rep, err)
	}
	rep, err = d.CollectBlobs(ctx, store, 0, false)
	if err != nil || len(rep.Marked) != 2 || len(rep.Removed) != 0 || len(rep.OrphanFilesRemoved) != 1 || store.Exists(orphan) {
		t.Fatalf("mark: %+v %v", rep, err)
	}
	if b, _ := d.Read().GetBlob(ctx, dead); b == nil || b.StorageState != "pending_delete" {
		t.Fatalf("not marked: %+v", b)
	}
	// An import re-references one of them before the grace period ends.
	blobResource(t, d, store, owner, []byte("revived later"))
	fc.Advance(time.Hour)
	rep, err = d.CollectBlobs(ctx, store, 0, false)
	if err != nil || len(rep.Removed) != 1 || rep.Removed[0] != dead {
		t.Fatalf("remove: %+v %v", rep, err)
	}
	if store.Exists(dead) || !store.Exists(revived) || !store.Exists(kept) {
		t.Fatal("wrong files collected")
	}
	if b, _ := d.Read().GetBlob(ctx, dead); b != nil {
		t.Fatal("record not removed")
	}
	if b, _ := d.Read().GetBlob(ctx, revived); b == nil || b.StorageState != "available" {
		t.Fatalf("revived: %+v", b)
	}
	if h, err := d.CheckIntegrity(ctx, store, CheckOptions{VerifyBlobHashes: true}); err != nil || h.State != HealthOK {
		t.Fatalf("health after gc: %+v %v", h, err)
	}
}
