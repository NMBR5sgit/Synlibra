package transfers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
)

// Transfer tests use a real database, blob store and authorization engine.

var ctx = context.Background()

type env struct {
	t     *testing.T
	db    *storage.DB
	clk   *clock.Fake
	blobs *blobs.Store
	svc   *Service
	owner Owner
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	db, err := storage.Open(ctx, filepath.Join(dir, "core.db"), storage.Options{Create: true, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	bs, err := blobs.Open(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	sys, own, machine := ids.New(), ids.New(), ids.New()
	if err := db.WithTx(ctx, func(tx *storage.Tx) error {
		for _, p := range []*storage.Principal{{ID: sys, Type: "system", DisplayName: "core", Source: "system", Status: "active"},
			{ID: own, Type: "local_user", DisplayName: "owner", Source: "local", Status: "active"}} {
			if err := tx.InsertPrincipal(ctx, p); err != nil {
				return err
			}
		}
		if err := tx.InsertMachine(ctx, &storage.Machine{ID: machine, Fingerprint: ids.New(), Status: "active"}); err != nil {
			return err
		}
		if err := tx.SetSetting(ctx, storage.SettingAuthzGeneration, int64(1), nil); err != nil {
			return err
		}
		_, err := authorization.EnsureOwnerAuthority(ctx, tx, own, sys)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	az := authorization.New(authorization.Options{Clock: clk, SystemPrincipalID: sys, LocalMachineID: machine})
	return &env{t: t, db: db, clk: clk, blobs: bs, svc: New(db, bs, az),
		owner: Owner{Subject: authorization.Subject{PrincipalID: own, MachineID: machine}, ConnectionID: "conn-1"}}
}

func wantCode(t *testing.T, err error, c errs.Code) {
	t.Helper()
	var e *errs.E
	if !errors.As(err, &e) || e.Code != c {
		t.Fatalf("want %s, got %v", c, err)
	}
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func (e *env) begin(o Owner, data []byte, purpose, media string) string {
	e.t.Helper()
	r, err := e.svc.Begin(ctx, o, BeginInput{Direction: "upload", ContentSize: int64(len(data)), SHA256: digest(data), MediaType: media, Purpose: purpose})
	if err != nil {
		e.t.Fatal(err)
	}
	if r.MaximumChunkSize != MaxChunkSize {
		e.t.Fatalf("chunk size %d", r.MaximumChunkSize)
	}
	return r.TransferID
}

func chunk(data []byte, i int) []byte {
	end := min((i+1)*MaxChunkSize, len(data))
	return data[i*MaxChunkSize : end]
}

func TestUploadInChunks(t *testing.T) {
	e := newEnv(t)
	data := bytes.Repeat([]byte("0123456789abcdef"), (2*MaxChunkSize+1000)/16) // 3 chunks
	id := e.begin(e.owner, data, PurposeAttachment, "application/octet-stream")

	// Geometry: offset must equal index*256 KiB; chunks in order; full size.
	_, err := e.svc.Upload(ctx, e.owner, id, 0, 1, chunk(data, 0))
	wantCode(t, err, errs.TransferInvalidChunk)
	_, err = e.svc.Upload(ctx, e.owner, id, 1, MaxChunkSize, chunk(data, 1))
	wantCode(t, err, errs.TransferInvalidChunk) // out of order
	_, err = e.svc.Upload(ctx, e.owner, id, 0, 0, chunk(data, 0)[:100])
	wantCode(t, err, errs.TransferInvalidChunk) // short non-final chunk
	_, err = e.svc.Upload(ctx, e.owner, id, 9, 9*MaxChunkSize, []byte("x"))
	wantCode(t, err, errs.TransferInvalidChunk) // out of range

	r, err := e.svc.Upload(ctx, e.owner, id, 0, 0, chunk(data, 0))
	if err != nil || r.NextChunkIndex != 1 || r.ReceivedBytes != MaxChunkSize || r.Final {
		t.Fatalf("chunk 0: %+v %v", r, err)
	}
	// Duplicate with identical bytes: no-op. With different bytes: rejected.
	if r, err = e.svc.Upload(ctx, e.owner, id, 0, 0, chunk(data, 0)); err != nil || r.NextChunkIndex != 1 {
		t.Fatalf("duplicate: %+v %v", r, err)
	}
	other := append([]byte{}, chunk(data, 0)...)
	other[5] ^= 1
	_, err = e.svc.Upload(ctx, e.owner, id, 0, 0, other)
	wantCode(t, err, errs.TransferInvalidChunk)

	// Finishing early is incomplete.
	_, err = e.svc.Finish(ctx, e.owner, id)
	wantCode(t, err, errs.TransferIncomplete)

	// Ownership: another connection, agent or principal sees nothing.
	otherConn := e.owner
	otherConn.ConnectionID = "conn-2"
	_, err = e.svc.Upload(ctx, otherConn, id, 1, MaxChunkSize, chunk(data, 1))
	wantCode(t, err, errs.TransferNotFound)
	stranger := Owner{Subject: authorization.Subject{PrincipalID: ids.New(), MachineID: e.owner.Subject.MachineID}, ConnectionID: "conn-1"}
	_, err = e.svc.Upload(ctx, stranger, id, 1, MaxChunkSize, chunk(data, 1))
	wantCode(t, err, errs.TransferNotFound)
	_, err = e.svc.Cancel(ctx, stranger, id)
	wantCode(t, err, errs.TransferNotFound)

	for i := 1; i < 3; i++ {
		if r, err = e.svc.Upload(ctx, e.owner, id, int64(i), int64(i*MaxChunkSize), chunk(data, i)); err != nil {
			t.Fatal(err)
		}
	}
	if !r.Final || r.ReceivedBytes != int64(len(data)) {
		t.Fatalf("final chunk %+v", r)
	}
	f, err := e.svc.Finish(ctx, e.owner, id)
	if err != nil || f.Status != "finished" || f.SHA256 != digest(data) {
		t.Fatalf("finish %+v %v", f, err)
	}
	if !e.blobs.Exists(digest(data)) {
		t.Fatal("finished content not stored")
	}
	if _, err := os.Stat(e.svc.partPath(id)); !os.IsNotExist(err) {
		t.Fatal("partial file left behind")
	}
	x, err := e.svc.Finished(ctx, e.db.Read(), e.owner.Subject, id, PurposeAttachment)
	if err != nil || *x.SourceBlob != digest(data) {
		t.Fatalf("finished lookup: %+v %v", x, err)
	}
	// Purpose binding: an attachment upload is not a package.
	_, err = e.svc.Finished(ctx, e.db.Read(), e.owner.Subject, id, PurposePackage)
	if err == nil {
		t.Fatal("purpose not enforced")
	}
	// Closed transfers accept nothing more.
	_, err = e.svc.Upload(ctx, e.owner, id, 0, 0, chunk(data, 0))
	wantCode(t, err, errs.TransferNotFound)
}

func TestFinishVerifiesDigestAndType(t *testing.T) {
	e := newEnv(t)
	data := []byte("hello")
	r, err := e.svc.Begin(ctx, e.owner, BeginInput{Direction: "upload", ContentSize: 5, SHA256: digest([]byte("other")),
		MediaType: "text/plain", Purpose: PurposeAttachment})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Upload(ctx, e.owner, r.TransferID, 0, 0, data); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.Finish(ctx, e.owner, r.TransferID)
	wantCode(t, err, errs.TransferDigest)
	if e.blobs.Exists(digest(data)) {
		t.Fatal("mismatching content stored")
	}

	// Packages must be ZIP archives.
	id := e.begin(e.owner, data, PurposePackage, PackageMediaType)
	if _, err := e.svc.Upload(ctx, e.owner, id, 0, 0, data); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.Finish(ctx, e.owner, id)
	wantCode(t, err, errs.PackageInvalid)
}

func TestBeginValidation(t *testing.T) {
	e := newEnv(t)
	sha := digest([]byte("x"))
	for _, c := range []struct {
		in   BeginInput
		want errs.Code
	}{
		{BeginInput{Direction: "download", ContentSize: 1, SHA256: sha, MediaType: "text/plain", Purpose: PurposeAttachment}, errs.APIInvalidRequest},
		{BeginInput{Direction: "upload", ContentSize: 1, SHA256: sha, MediaType: "text/plain", Purpose: "resource_revision"}, errs.APIInvalidRequest},
		{BeginInput{Direction: "upload", ContentSize: 1, SHA256: sha, MediaType: "text/plain", Purpose: PurposePackageExport}, errs.APIInvalidRequest},
		{BeginInput{Direction: "upload", ContentSize: 1, SHA256: "ABC", MediaType: "text/plain", Purpose: PurposeAttachment}, errs.APIInvalidRequest},
		{BeginInput{Direction: "upload", ContentSize: 1, SHA256: sha, MediaType: "text/plain", Purpose: PurposePackage}, errs.APIInvalidRequest},
		{BeginInput{Direction: "upload", ContentSize: -1, SHA256: sha, MediaType: "text/plain", Purpose: PurposeAttachment}, errs.APIInvalidRequest},
		{BeginInput{Direction: "upload", ContentSize: MaxAttachmentSize + 1, SHA256: sha, MediaType: "text/plain", Purpose: PurposeAttachment}, errs.TransferTooLarge},
		{BeginInput{Direction: "upload", ContentSize: MaxPackageSize + 1, SHA256: sha, MediaType: "application/zip", Purpose: PurposePackage}, errs.TransferTooLarge},
	} {
		_, err := e.svc.Begin(ctx, e.owner, c.in)
		wantCode(t, err, c.want)
	}
	// A principal without the purpose's permission is refused.
	stranger := ids.New()
	if err := e.db.WithTx(ctx, func(tx *storage.Tx) error {
		return tx.InsertPrincipal(ctx, &storage.Principal{ID: stranger, Type: "local_user", DisplayName: "s", Source: "local", Status: "active"})
	}); err != nil {
		t.Fatal(err)
	}
	so := Owner{Subject: authorization.Subject{PrincipalID: stranger, MachineID: e.owner.Subject.MachineID}, ConnectionID: "c"}
	_, err := e.svc.Begin(ctx, so, BeginInput{Direction: "upload", ContentSize: 1, SHA256: sha, MediaType: "application/zip", Purpose: PurposePackage})
	wantCode(t, err, errs.PermissionDenied)
}

func TestCancelAndExpiry(t *testing.T) {
	e := newEnv(t)
	data := []byte("PK\x03\x04 not really")
	id := e.begin(e.owner, data, PurposePackage, "application/zip")
	r, err := e.svc.Cancel(ctx, e.owner, id)
	if err != nil || r.Status != "cancelled" {
		t.Fatalf("cancel %+v %v", r, err)
	}
	_, err = e.svc.Upload(ctx, e.owner, id, 0, 0, data)
	wantCode(t, err, errs.TransferNotFound)
	if _, err := os.Stat(e.svc.partPath(id)); !os.IsNotExist(err) {
		t.Fatal("partial file left after cancel")
	}

	id = e.begin(e.owner, data, PurposePackage, "application/zip")
	e.clk.Advance(DefaultLifetime + time.Second)
	_, err = e.svc.Upload(ctx, e.owner, id, 0, 0, data)
	wantCode(t, err, errs.TransferExpired)

	// Expired transfers are purged when the next transfer begins.
	id = e.begin(e.owner, data, PurposePackage, "application/zip")
	e.clk.Advance(DefaultLifetime + time.Second)
	e.begin(e.owner, data, PurposePackage, "application/zip")
	x, _ := e.db.Read().GetTransfer(ctx, id)
	if x.Status != "expired" {
		t.Fatalf("not purged: %s", x.Status)
	}
	if _, err := os.Stat(e.svc.partPath(id)); !os.IsNotExist(err) {
		t.Fatal("expired partial file left")
	}

	// Lost partial storage (Core restart clears temp files) fails the transfer.
	id = e.begin(e.owner, data, PurposePackage, "application/zip")
	os.Remove(e.svc.partPath(id))
	_, err = e.svc.Upload(ctx, e.owner, id, 0, 0, data)
	wantCode(t, err, errs.TransferIncomplete)
}

func TestDownload(t *testing.T) {
	e := newEnv(t)
	data := bytes.Repeat([]byte{7}, MaxChunkSize+10)
	sha, _, err := e.blobs.Put(bytes.NewReader(data), digest(data), int64(len(data)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var r *BeginResult
	if err := e.db.WithTx(ctx, func(tx *storage.Tx) error {
		if err := tx.UpsertBlob(ctx, sha, int64(len(data)), PackageMediaType); err != nil {
			return err
		}
		var err error
		r, err = e.svc.CreateDownload(ctx, tx, e.owner, sha, int64(len(data)), PackageMediaType, PurposePackageExport)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Uploading into a download is refused.
	_, err = e.svc.Upload(ctx, e.owner, r.TransferID, 0, 0, data[:MaxChunkSize])
	wantCode(t, err, errs.APIInvalidRequest)
	_, _, err = e.svc.Download(ctx, e.owner, r.TransferID, 1, 1)
	wantCode(t, err, errs.TransferInvalidChunk)
	var got []byte
	for i := int64(0); i < 2; i++ {
		b, cr, err := e.svc.Download(ctx, e.owner, r.TransferID, i, i*MaxChunkSize)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, b...)
		if cr.Final != (i == 1) {
			t.Fatalf("final flag at %d", i)
		}
	}
	if !bytes.Equal(got, data) {
		t.Fatal("downloaded content differs")
	}
	stranger := Owner{Subject: authorization.Subject{PrincipalID: ids.New(), MachineID: e.owner.Subject.MachineID}, ConnectionID: "conn-1"}
	_, _, err = e.svc.Download(ctx, stranger, r.TransferID, 0, 0)
	wantCode(t, err, errs.TransferNotFound)
	if f, err := e.svc.Finish(ctx, e.owner, r.TransferID); err != nil || f.Status != "finished" {
		t.Fatalf("finish download %+v %v", f, err)
	}
	_, _, err = e.svc.Download(ctx, e.owner, r.TransferID, 0, 0)
	wantCode(t, err, errs.TransferNotFound)
}
