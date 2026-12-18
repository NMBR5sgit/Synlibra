package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/packages"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
	"github.com/NMBR5sgit/Synlibra/internal/transfers"
)

func TestPackageMethodsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	f := newAuthzFixture(t, func(s *Server) {
		bs, err := blobs.Open(filepath.Join(dir, "blobs"))
		if err != nil {
			t.Fatal(err)
		}
		s.deps.Blobs = bs
	})
	c := f.client(t, true)
	call := func(method string, key *string, params map[string]any, out any) error {
		return c.Call(ctxT(t), method, key, params, out)
	}
	mk := func(name, deps string) resources.MutationResult {
		var r resources.MutationResult
		if err := call("resource.create", nil, map[string]any{"document": factDocument(name, deps), "expected_scope": "personal",
			"change_reason": "initial", "initial_state": "active"}, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	a := mk("Alpha", "[]")
	b := mk("Beta", `[{"resource_id":"`+a.ResourceID+`","version_constraint":"^1.0.0","required":true,"pinned_revision_id":null}]`)

	// Export with the required dependency and download it in chunks.
	var exp packages.ExportResult
	if err := call("package.export", nil, map[string]any{"resource_ids": []string{b.ResourceID}, "include_required_dependencies": true,
		"package": map[string]any{"name": "Pair", "version": "2.1.0"}}, &exp); err != nil {
		t.Fatal(err)
	}
	if len(exp.Resources) != 2 || exp.Signed {
		t.Fatalf("export %+v", exp)
	}
	var pkg []byte
	for i := int64(0); ; i++ {
		var ch transfers.ChunkResult
		if err := call("content.transfer_chunk", nil, map[string]any{"transfer_id": exp.TransferID, "chunk_index": i,
			"offset": i * transfers.MaxChunkSize}, &ch); err != nil {
			t.Fatal(err)
		}
		b, err := base64.StdEncoding.DecodeString(*ch.DataBase64)
		if err != nil {
			t.Fatal(err)
		}
		pkg = append(pkg, b...)
		if ch.Final {
			break
		}
	}
	sum := sha256.Sum256(pkg)
	if hex.EncodeToString(sum[:]) != exp.PackageSHA256 {
		t.Fatal("downloaded package digest differs")
	}
	// Clients cannot begin downloads.
	wantCode(t, call("content.begin_transfer", nil, map[string]any{"direction": "download", "content_size": 1,
		"sha256": exp.PackageSHA256, "media_type": "application/zip", "purpose": "package"}, nil), errs.APIInvalidRequest)

	// Upload it back.
	var begin transfers.BeginResult
	if err := call("content.begin_transfer", nil, map[string]any{"direction": "upload", "content_size": len(pkg),
		"sha256": exp.PackageSHA256, "media_type": transfers.PackageMediaType, "purpose": "package"}, &begin); err != nil {
		t.Fatal(err)
	}
	wantCode(t, call("content.transfer_chunk", nil, map[string]any{"transfer_id": begin.TransferID, "chunk_index": 0, "offset": 0,
		"data_base64": "not base64!"}, nil), errs.APIInvalidRequest)
	// Another connection of the same user cannot write into this transfer.
	c2 := f.client(t, true)
	wantCode(t, c2.Call(ctxT(t), "content.transfer_chunk", nil, map[string]any{"transfer_id": begin.TransferID, "chunk_index": 0,
		"offset": 0, "data_base64": base64.StdEncoding.EncodeToString(pkg)}, nil), errs.TransferNotFound)
	for i, off := 0, 0; off < len(pkg); i, off = i+1, off+transfers.MaxChunkSize {
		end := min(off+transfers.MaxChunkSize, len(pkg))
		if err := call("content.transfer_chunk", nil, map[string]any{"transfer_id": begin.TransferID, "chunk_index": i, "offset": off,
			"data_base64": base64.StdEncoding.EncodeToString(pkg[off:end])}, nil); err != nil {
			t.Fatal(err)
		}
	}
	var fin transfers.FinishResult
	if err := call("content.finish_transfer", nil, map[string]any{"transfer_id": begin.TransferID}, &fin); err != nil || fin.Status != "finished" {
		t.Fatalf("finish %+v %v", fin, err)
	}

	// Validate as copy, then import idempotently.
	var rep packages.Report
	if err := call("package.validate", nil, map[string]any{"transfer_id": begin.TransferID, "operation": "copy"}, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Package.Name != "Pair" || rep.Package.Version != "2.1.0" || len(rep.Resources) != 2 || rep.Signature.Result != packages.OutcomeUnsigned {
		t.Fatalf("report %+v", rep)
	}
	wantCode(t, call("package.import", nil, map[string]any{"validated_import_id": rep.ValidatedImportID, "operation": "copy"}, nil), errs.APIInvalidRequest)
	key := "import-" + ids.New()
	params := map[string]any{"validated_import_id": rep.ValidatedImportID, "operation": "copy", "expected_changes": []any{}}
	var imp packages.ImportResult
	if err := call("package.import", &key, params, &imp); err != nil {
		t.Fatal(err)
	}
	if len(imp.Resources) != 2 || imp.Resources[0].ResourceID == a.ResourceID || imp.ChangeSequence == 0 {
		t.Fatalf("import %+v", imp)
	}
	var replay packages.ImportResult
	if err := call("package.import", &key, params, &replay); err != nil || replay.ImportID != imp.ImportID ||
		replay.Resources[0].ResourceID != imp.Resources[0].ResourceID {
		t.Fatalf("replay %+v %v", replay, err)
	}
	// Without the key a second commit is refused (single use).
	wantCode(t, call("package.import", nil, params, nil), errs.PackageInvalid)
	var got resources.GetResult
	if err := call("resource.get", nil, map[string]any{"resource_id": imp.Resources[1].ResourceID}, &got); err != nil {
		t.Fatal(err)
	}
	if got.Resource.LifecycleState != "draft" || got.Resource.TrustLevel != "untrusted" {
		t.Fatalf("imported %+v", got.Resource)
	}
}
