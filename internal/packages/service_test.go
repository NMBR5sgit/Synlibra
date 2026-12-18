package packages

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
	"github.com/NMBR5sgit/Synlibra/internal/transfers"
)

// Service tests run against a real SQLite database, blob store and
// authorization engine (no mocks). Each env is an independent Core
// installation, so "another machine" is just another env.

var ctx = context.Background()

type env struct {
	t                   *testing.T
	dir                 string
	db                  *storage.DB
	clk                 *clock.Fake
	blobs               *blobs.Store
	res                 *resources.Service
	xfer                *transfers.Service
	pkgs                *Service
	sys, owner, machine string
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
	e := &env{t: t, dir: dir, db: db, clk: clk, blobs: bs, sys: ids.New(), owner: ids.New(), machine: ids.New()}
	e.tx(func(tx *storage.Tx) error {
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: e.sys, Type: "system", DisplayName: "core", Source: "system", Status: "active"}); err != nil {
			return err
		}
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: e.owner, Type: "local_user", DisplayName: "owner", Source: "local", Status: "active"}); err != nil {
			return err
		}
		if err := tx.InsertMachine(ctx, &storage.Machine{ID: e.machine, Fingerprint: ids.New(), Status: "active"}); err != nil {
			return err
		}
		if err := tx.SetSetting(ctx, storage.SettingAuthzGeneration, int64(1), nil); err != nil {
			return err
		}
		_, err := authorization.EnsureOwnerAuthority(ctx, tx, e.owner, e.sys)
		return err
	})
	az := authorization.New(authorization.Options{Clock: clk, SystemPrincipalID: e.sys, LocalMachineID: e.machine})
	e.res = resources.NewService(az, func() []string {
		return []string{"resource.read", "resource.lifecycle", "content.transfer", "package.import", "package.export"}
	})
	e.xfer = transfers.New(db, bs, az)
	e.pkgs = New(db, bs, e.res, e.xfer)
	return e
}

func (e *env) tx(fn func(tx *storage.Tx) error) {
	e.t.Helper()
	if err := e.db.WithTx(ctx, fn); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) caller(p string) resources.Caller {
	return resources.Caller{Subject: authorization.Subject{PrincipalID: p, MachineID: e.machine}, CorrelationID: ids.New()}
}

func (e *env) own() resources.Caller { return e.caller(e.owner) }

func (e *env) grant(holder, perm, user string) {
	e.tx(func(tx *storage.Tx) error {
		by := e.owner
		g := &storage.Grant{ID: ids.New(), PrincipalID: holder, Permission: perm, ScopeType: authorization.ScopeUser, ScopeID: &user, GrantSource: "local", GrantedBy: &by}
		if err := tx.InsertGrant(ctx, g); err != nil {
			return err
		}
		gen, _, err := tx.Generations(ctx)
		if err != nil {
			return err
		}
		return tx.SetSetting(ctx, storage.SettingAuthzGeneration, gen+1, nil)
	})
}

// user creates a local user holding perms on its own scope.
func (e *env) user(perms ...string) resources.Caller {
	id := ids.New()
	e.tx(func(tx *storage.Tx) error {
		return tx.InsertPrincipal(ctx, &storage.Principal{ID: id, Type: "local_user", DisplayName: "u", Source: "local", Status: "active"})
	})
	for _, p := range perms {
		e.grant(id, p, id)
	}
	return e.caller(id)
}

// agent registers an agent for user with perms on the user's scope.
func (e *env) agent(user string, perms ...string) resources.Caller {
	p, inst := ids.New(), ids.New()
	e.tx(func(tx *storage.Tx) error {
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: p, Type: "agent", DisplayName: "a", Source: "local", Status: "active"}); err != nil {
			return err
		}
		return tx.InsertAgentInstance(ctx, &storage.AgentInstance{ID: inst, PrincipalID: p, UserPrincipalID: user, MachineID: e.machine,
			AgentType: "test", AgentName: "agent", AdapterVersion: "1.0.0", CoreAPIVersion: "1.0", CapabilityLevel: 2, Status: "active"})
	})
	for _, perm := range perms {
		e.grant(p, perm, user)
	}
	return resources.Caller{Subject: authorization.Subject{PrincipalID: p, AgentInstanceID: inst, MachineID: e.machine}}
}

func code(err error) errs.Code {
	var e *errs.E
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func wantCode(t *testing.T, err error, c errs.Code) *errs.E {
	t.Helper()
	var e *errs.E
	if !errors.As(err, &e) || e.Code != c {
		t.Fatalf("want %s, got %v", c, err)
	}
	return e
}

func (e *env) create(c resources.Caller, doc, state string) *resources.MutationResult {
	e.t.Helper()
	raw, err := canonjson.Decode([]byte(doc), 0)
	if err != nil {
		e.t.Fatal(err)
	}
	var r *resources.MutationResult
	e.tx(func(tx *storage.Tx) error {
		var err error
		r, err = e.res.Create(ctx, tx, c, resources.CreateInput{Document: raw, ExpectedScope: "personal", ChangeReason: "test", InitialState: state})
		return err
	})
	return r
}

// putBlob stores attachment content as an available blob.
func (e *env) putBlob(data []byte) {
	e.t.Helper()
	s := sha256.Sum256(data)
	sha := hex.EncodeToString(s[:])
	if _, _, err := e.blobs.Put(bytes.NewReader(data), sha, int64(len(data)), 1<<20); err != nil {
		e.t.Fatal(err)
	}
	e.tx(func(tx *storage.Tx) error {
		return tx.UpsertBlob(ctx, sha, int64(len(data)), "application/octet-stream")
	})
}

func owner(c resources.Caller) transfers.Owner {
	return transfers.Owner{Subject: c.Subject, ConnectionID: "conn-" + c.Subject.PrincipalID}
}

// upload sends a package through the content-transfer service.
func (e *env) upload(c resources.Caller, b []byte) (string, error) {
	s := sha256.Sum256(b)
	o := owner(c)
	r, err := e.xfer.Begin(ctx, o, transfers.BeginInput{Direction: "upload", ContentSize: int64(len(b)), SHA256: hex.EncodeToString(s[:]),
		MediaType: transfers.PackageMediaType, Purpose: transfers.PurposePackage})
	if err != nil {
		return "", err
	}
	for i, off := 0, 0; off < len(b); i, off = i+1, off+transfers.MaxChunkSize {
		end := min(off+transfers.MaxChunkSize, len(b))
		if _, err := e.xfer.Upload(ctx, o, r.TransferID, int64(i), int64(off), b[off:end]); err != nil {
			return "", err
		}
	}
	if _, err := e.xfer.Finish(ctx, o, r.TransferID); err != nil {
		return "", err
	}
	return r.TransferID, nil
}

func (e *env) validate(c resources.Caller, b []byte, in ValidateInput) (*Report, error) {
	e.t.Helper()
	id, err := e.upload(c, b)
	if err != nil {
		e.t.Fatalf("upload: %v", err)
	}
	in.TransferID = id
	return e.pkgs.Validate(ctx, c, in)
}

func (e *env) commit(c resources.Caller, in ImportInput) (*ImportResult, error) {
	p, err := e.pkgs.Prepare(ctx, c, in)
	if err != nil {
		return nil, err
	}
	var out *ImportResult
	err = e.db.WithTx(ctx, func(tx *storage.Tx) error {
		var err error
		out, err = e.pkgs.Commit(ctx, tx, c, p)
		return err
	})
	return out, err
}

// importPkg validates and commits with the reported expected changes.
func (e *env) importPkg(c resources.Caller, b []byte, op string, activate bool) (*Report, *ImportResult, error) {
	e.t.Helper()
	rep, err := e.validate(c, b, ValidateInput{Operation: op, Activate: activate})
	if err != nil {
		return nil, nil, err
	}
	out, err := e.commit(c, ImportInput{ValidatedImportID: rep.ValidatedImportID, Operation: op, ExpectedChanges: rep.ExpectedChanges})
	return rep, out, err
}

// export runs package.export and downloads the archive.
func (e *env) export(c resources.Caller, in ExportInput) (*ExportResult, []byte) {
	e.t.Helper()
	r, err := e.pkgs.Export(ctx, c, owner(c), in)
	if err != nil {
		e.t.Fatalf("export: %v", err)
	}
	var out []byte
	for i := int64(0); ; i++ {
		b, cr, err := e.xfer.Download(ctx, owner(c), r.TransferID, i, i*transfers.MaxChunkSize)
		if err != nil {
			e.t.Fatalf("download: %v", err)
		}
		out = append(out, b...)
		if cr.Final {
			break
		}
	}
	if s := sha256.Sum256(out); hex.EncodeToString(s[:]) != r.PackageSHA256 || int64(len(out)) != r.ContentSize {
		e.t.Fatal("downloaded package differs from the reported digest")
	}
	return r, out
}

func (e *env) current(id string) (*storage.Resource, *resources.Document) {
	e.t.Helper()
	r, err := e.db.Read().GetResource(ctx, id)
	if err != nil || r == nil {
		e.t.Fatalf("resource %s: %v", id, err)
	}
	rev, err := e.db.Read().GetRevision(ctx, *r.CurrentRevisionID)
	if err != nil {
		e.t.Fatal(err)
	}
	d, err := e.res.Validator().ParseStored(*rev.ContentJSON)
	if err != nil {
		e.t.Fatal(err)
	}
	return r, d
}

func (e *env) resourceCount() int {
	// The owner holds global read, so this sees every resource.
	r, err := e.res.List(ctx, e.db.Read(), e.own(), resources.ListFilters{}, resources.MaxPageSize, nil, "")
	if err != nil {
		e.t.Fatal(err)
	}
	return len(r.Resources)
}

// source creates A (active, with an attachment) and B (active, requiring A).
func source(t *testing.T) (*env, *resources.MutationResult, *resources.MutationResult, []byte) {
	e := newEnv(t)
	data := []byte("attachment content for export")
	e.putBlob(data)
	_, ref := attachmentRef(data)
	a := e.create(e.own(), authored("A", `[]`, ref), "active")
	b := e.create(e.own(), authored("B", depOn(a.ResourceID, true), `[]`), "active")
	return e, a, b, data
}

func TestExportAndCopyIntoAnotherInstallation(t *testing.T) {
	src, a, b, data := source(t)
	r, pkg := src.export(src.own(), ExportInput{ResourceIDs: []string{b.ResourceID}, IncludeRequiredDependencies: true})
	if len(r.Resources) != 2 || len(r.ExternalDependencies) != 0 || r.Signed {
		t.Fatalf("export result %+v", r)
	}
	// The exported package validates independently of the exporting Core.
	if err := validate(pkg, DefaultLimits); err != nil {
		t.Fatalf("exported package: %v", err)
	}

	dst := newEnv(t) // no Dashboard, no shared state: just another Core
	rep, out, err := dst.importPkg(dst.own(), pkg, OpCopy, false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Signature.Result != OutcomeUnsigned || rep.Signature.TrustLevel != "untrusted" || len(rep.ExpectedChanges) != 0 {
		t.Fatalf("report %+v", rep)
	}
	local := map[string]string{}
	for _, it := range out.Resources {
		if !it.Created || it.ResourceID == it.OriginalResourceID || it.LifecycleState != "draft" || it.TrustLevel != "untrusted" || it.EffectiveTier != 2 {
			t.Fatalf("copied item %+v", it)
		}
		local[it.OriginalResourceID] = it.ResourceID
	}
	// Internal dependency remapped to the copy of A.
	_, bd := dst.current(local[b.ResourceID])
	if bd.Dependencies[0].ResourceID != local[a.ResourceID] {
		t.Fatalf("dependency not remapped: %+v", bd.Dependencies)
	}
	// Attachment staged and available.
	_, ad := dst.current(local[a.ResourceID])
	if !dst.blobs.Exists(ad.Attachments[0].SHA256) || ad.Attachments[0].Size != int64(len(data)) {
		t.Fatal("attachment not staged")
	}
	// Provenance records the original identity and package.
	pr, err := dst.db.Read().ProvenanceOfResource(ctx, local[b.ResourceID])
	if err != nil || len(pr) != 1 || pr[0].OriginalResourceID != b.ResourceID || pr[0].Operation != OpCopy ||
		pr[0].SignatureResult != OutcomeUnsigned || pr[0].PackageHash != r.PackageSHA256 {
		t.Fatalf("provenance %+v %v", pr, err)
	}
	// Copying again yields yet another independent set.
	_, out2, err := dst.importPkg(dst.own(), pkg, OpCopy, false)
	if err != nil || out2.Resources[0].ResourceID == out.Resources[0].ResourceID {
		t.Fatalf("second copy: %+v %v", out2, err)
	}
}

func TestInstallUpdate(t *testing.T) {
	src, a, b, _ := source(t)
	_, pkg := src.export(src.own(), ExportInput{ResourceIDs: []string{a.ResourceID, b.ResourceID}})

	// Into another installation: creates the same identities.
	dst := newEnv(t)
	rep, out, err := dst.importPkg(dst.own(), pkg, OpInstallUpdate, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range out.Resources {
		if it.ResourceID != it.OriginalResourceID || !it.Created || it.LifecycleState != "active" {
			t.Fatalf("installed item %+v", it)
		}
	}
	if len(rep.ExpectedChanges) != 0 {
		t.Fatalf("expected changes for fresh install %+v", rep.ExpectedChanges)
	}

	// Into the source installation: updates with explicit confirmation.
	rep, err = src.validate(src.own(), pkg, ValidateInput{Operation: OpInstallUpdate})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.ExpectedChanges) != 2 {
		t.Fatalf("expected changes %+v", rep.ExpectedChanges)
	}
	// No silent replacement: the confirmation must match exactly.
	_, err = src.commit(src.own(), ImportInput{ValidatedImportID: rep.ValidatedImportID, Operation: OpInstallUpdate, ExpectedChanges: []Change{}})
	if e := wantCode(t, err, errs.PackageInvalid); e.Details["check"] != "expected_changes" {
		t.Fatalf("details %v", e.Details)
	}
	// The failed commit rolled back; a stale expectation is also refused.
	stale := append([]Change{}, rep.ExpectedChanges...)
	stale[0].ExpectedRevisionID = ids.New()
	_, err = src.commit(src.own(), ImportInput{ValidatedImportID: rep.ValidatedImportID, Operation: OpInstallUpdate, ExpectedChanges: stale})
	wantCode(t, err, errs.PackageInvalid)
	// Wrong operation for the validated import.
	_, err = src.commit(src.own(), ImportInput{ValidatedImportID: rep.ValidatedImportID, Operation: OpCopy, ExpectedChanges: rep.ExpectedChanges})
	wantCode(t, err, errs.PackageInvalid)
	out, err = src.commit(src.own(), ImportInput{ValidatedImportID: rep.ValidatedImportID, Operation: OpInstallUpdate, ExpectedChanges: rep.ExpectedChanges})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range out.Resources {
		if it.Created || it.RevisionSequence != 2 || it.LifecycleState != "active" {
			t.Fatalf("updated item %+v", it)
		}
	}
	// Single use.
	_, err = src.commit(src.own(), ImportInput{ValidatedImportID: rep.ValidatedImportID, Operation: OpInstallUpdate, ExpectedChanges: rep.ExpectedChanges})
	wantCode(t, err, errs.PackageInvalid)

	// A change after validation invalidates the confirmation.
	rep, err = src.validate(src.own(), pkg, ValidateInput{Operation: OpInstallUpdate})
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := src.current(a.ResourceID)
	src.tx(func(tx *storage.Tx) error {
		raw, _ := canonjson.Decode([]byte(authored("A edited", `[]`, `[]`)), 0)
		_, err := src.res.Update(ctx, tx, src.own(), resources.UpdateInput{ResourceID: a.ResourceID, ExpectedRevisionID: *cur.CurrentRevisionID,
			Document: raw, ChangeReason: "edit"})
		return err
	})
	_, err = src.commit(src.own(), ImportInput{ValidatedImportID: rep.ValidatedImportID, Operation: OpInstallUpdate, ExpectedChanges: rep.ExpectedChanges})
	wantCode(t, err, errs.PackageInvalid)
}

func TestExternalDependencyPreserved(t *testing.T) {
	src, a, b, _ := source(t)
	r, pkg := src.export(src.own(), ExportInput{ResourceIDs: []string{b.ResourceID}})
	if len(r.Resources) != 1 || len(r.ExternalDependencies) != 1 || r.ExternalDependencies[0].ResourceID != a.ResourceID {
		t.Fatalf("export %+v", r)
	}
	dst := newEnv(t)
	rep, out, err := dst.importPkg(dst.own(), pkg, OpCopy, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Dependencies) != 1 || rep.Dependencies[0].Internal || rep.Dependencies[0].Status != resources.StatusMissing || len(rep.Warnings) < 2 {
		t.Fatalf("report deps %+v warnings %v", rep.Dependencies, rep.Warnings)
	}
	_, d := dst.current(out.Resources[0].ResourceID)
	if d.Dependencies[0].ResourceID != a.ResourceID {
		t.Fatal("external dependency must keep its original identifier")
	}
	// Activating it now fails atomically: nothing is left behind.
	before := dst.resourceCount()
	_, _, err = dst.importPkg(dst.own(), pkg, OpCopy, true)
	wantCode(t, err, errs.ResourceDependencyFailure)
	if dst.resourceCount() != before {
		t.Fatal("failed import left partial resources")
	}
}

func TestFailedImportLeavesNoPartialResources(t *testing.T) {
	e := newEnv(t)
	f := newFx(t)
	a := ids.New()
	f.add(a, authored("A", `[]`, `[]`))
	f.add(ids.New(), authored("B", depOn(ids.New(), true), `[]`)) // unresolvable required dependency
	_, _, err := e.importPkg(e.own(), f.bytes(nil), OpInstallUpdate, true)
	wantCode(t, err, errs.ResourceDependencyFailure)
	if n := e.resourceCount(); n != 0 {
		t.Fatalf("%d resources left after failed import", n)
	}
	if r, _ := e.db.Read().GetResource(ctx, a); r != nil {
		t.Fatal("A was committed")
	}
}

func TestFailedActivationPreservesPriorRevision(t *testing.T) {
	e := newEnv(t)
	a := e.create(e.own(), authored("A", `[]`, `[]`), "active")
	f := newFx(t)
	f.add(a.ResourceID, authored("A v2", depOn(ids.New(), true), `[]`))
	_, _, err := e.importPkg(e.own(), f.bytes(nil), OpInstallUpdate, false)
	wantCode(t, err, errs.ResourceDependencyFailure)
	r, d := e.current(a.ResourceID)
	if *r.CurrentRevisionID != a.RevisionID || d.Name != "A" || r.LifecycleState != "active" {
		t.Fatalf("prior revision not preserved: %+v %s", r, d.Name)
	}
	// Type mismatch with the existing resource is refused at validation.
	g := newFx(t)
	g.add(a.ResourceID, strings.Replace(authored("A doc", `[]`, `[]`), `"type":"fact"`, `"type":"document"`, 1))
	_, err = e.validate(e.own(), g.bytes(nil), ValidateInput{Operation: OpInstallUpdate})
	if code(err) == "" {
		t.Fatal("type change accepted")
	}
}

func TestPackagedDocumentChecks(t *testing.T) {
	e := newEnv(t)
	// Internal dependency cycle.
	f := newFx(t)
	a, b := ids.New(), ids.New()
	f.add(a, authored("A", depOn(b, true), `[]`))
	f.add(b, authored("B", depOn(a, true), `[]`))
	_, err := e.validate(e.own(), f.bytes(nil), ValidateInput{Operation: OpCopy})
	wantCode(t, err, errs.ResourceDependencyCycle)
	// Attachment reference without an inventoried attachment file.
	g := newFx(t)
	_, ref := attachmentRef([]byte("missing"))
	g.add(ids.New(), authored("A", `[]`, ref))
	_, err = e.validate(e.own(), g.bytes(nil), ValidateInput{Operation: OpCopy})
	if x := wantCode(t, err, errs.PackageInvalid); x.Details["check"] != CheckInventoryRule {
		t.Fatalf("details %v", x.Details)
	}
	// Invalid resource document.
	h := newFx(t)
	h.add(ids.New(), strings.Replace(authored("A", `[]`, `[]`), `"version":"1.0.0","publisher"`, `"version":"one","publisher"`, 1))
	_, err = e.validate(e.own(), h.bytes(nil), ValidateInput{Operation: OpCopy})
	if x := wantCode(t, err, errs.PackageInvalid); x.Details["check"] != CheckResource {
		t.Fatalf("details %v", x.Details)
	}
	// Invalid operation.
	_, err = e.validate(e.own(), newFxOne(t).bytes(nil), ValidateInput{Operation: "replace"})
	wantCode(t, err, errs.APIInvalidRequest)
}

func newFxOne(t *testing.T) *fx {
	f := newFx(t)
	f.add(ids.New(), authored("One", `[]`, `[]`))
	return f
}

func TestSignedPackages(t *testing.T) {
	src, a, _, _ := source(t)
	signer, err := CreateSigner(ctx, src.db, filepath.Join(src.dir, "keys"), "example-key-1", "example.publisher", "Example Publisher", src.owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateSigner(ctx, src.db, filepath.Join(src.dir, "keys"), "example-key-2", "example.publisher", "Example", src.owner); code(err) != errs.ResourceIdentityConflict {
		t.Fatalf("second key: %v", err)
	}
	loaded, err := LoadSigner(filepath.Join(src.dir, "keys"))
	if err != nil || !loaded.PublicKey().Equal(signer.PublicKey()) {
		t.Fatalf("reload signer: %v", err)
	}
	src.pkgs.Signer = signer
	// Agents cannot request signing.
	ag := src.agent(src.owner, "resource.read", "resource.export")
	_, err = src.pkgs.Export(ctx, ag, owner(ag), ExportInput{ResourceIDs: []string{a.ResourceID}, Sign: true})
	wantCode(t, err, errs.PermissionDenied)
	r, pkg := src.export(src.own(), ExportInput{ResourceIDs: []string{a.ResourceID}, Sign: true})
	if !r.Signed {
		t.Fatal("not signed")
	}

	// Trusted by the installation that holds the key.
	rep, out, err := src.importPkg(src.own(), pkg, OpCopy, false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Signature.Result != OutcomeTrusted || rep.Signature.TrustLevel != "locally_trusted" || out.Resources[0].TrustLevel != "locally_trusted" {
		t.Fatalf("trusted import %+v %+v", rep.Signature, out.Resources[0])
	}

	// Unknown publisher key elsewhere: untrusted, still importable.
	dst := newEnv(t)
	rep, err = dst.validate(dst.own(), pkg, ValidateInput{Operation: OpCopy})
	if err != nil || rep.Signature.Result != OutcomeUnknownKey || rep.Signature.TrustLevel != "untrusted" {
		t.Fatalf("unknown key: %+v %v", rep, err)
	}
	_, err = dst.validate(dst.own(), pkg, ValidateInput{Operation: OpCopy, RequireTrusted: true})
	wantCode(t, err, errs.PackageUntrusted)

	// A different key registered under the same key ID: invalid signature.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	bad := newEnv(t)
	if _, err := AddLocalAnchor(ctx, bad.db, "example-key-1", other, nil, nil, bad.owner); err != nil {
		t.Fatal(err)
	}
	_, err = bad.validate(bad.own(), pkg, ValidateInput{Operation: OpCopy})
	if x := wantCode(t, err, errs.PackageUntrusted); x.Details["signature_result"] != OutcomeInvalid {
		t.Fatalf("details %v", x.Details)
	}

	// The right key bound to another publisher: valid but untrusted.
	pid := "someone.else"
	vu := newEnv(t)
	if _, err := AddLocalAnchor(ctx, vu.db, "example-key-1", signer.PublicKey(), &pid, nil, vu.owner); err != nil {
		t.Fatal(err)
	}
	rep, err = vu.validate(vu.own(), pkg, ValidateInput{Operation: OpCopy})
	if err != nil || rep.Signature.Result != OutcomeValidUntrusted || rep.Signature.TrustLevel != "untrusted" {
		t.Fatalf("valid untrusted: %+v %v", rep, err)
	}

	// Explicit local trust decision, then revocation (final).
	tr := newEnv(t)
	if _, err := AddLocalAnchor(ctx, tr.db, "example-key-1", signer.PublicKey(), nil, nil, tr.owner); err != nil {
		t.Fatal(err)
	}
	rep, err = tr.validate(tr.own(), pkg, ValidateInput{Operation: OpCopy, RequireTrusted: true})
	if err != nil || rep.Signature.TrustLevel != "locally_trusted" {
		t.Fatalf("trusted after decision: %+v %v", rep, err)
	}
	if n, err := RevokeLocalAnchor(ctx, tr.db, "example-key-1", tr.owner); err != nil || n != 1 {
		t.Fatalf("revoke: %d %v", n, err)
	}
	// Committing an import validated before revocation is refused.
	_, err = tr.commit(tr.own(), ImportInput{ValidatedImportID: rep.ValidatedImportID, Operation: OpCopy, ExpectedChanges: []Change{}})
	wantCode(t, err, errs.PackageUntrusted)
	_, err = tr.validate(tr.own(), pkg, ValidateInput{Operation: OpCopy})
	if x := wantCode(t, err, errs.PackageUntrusted); x.Details["signature_result"] != OutcomeRevoked {
		t.Fatalf("details %v", x.Details)
	}

	// Trust that has ended: expired.
	ex := newEnv(t)
	until := "2026-12-18T12:30:00.000Z"
	if _, err := AddLocalAnchor(ctx, ex.db, "example-key-1", signer.PublicKey(), nil, &until, ex.owner); err != nil {
		t.Fatal(err)
	}
	ex.clk.Advance(time.Hour)
	_, err = ex.validate(ex.own(), pkg, ValidateInput{Operation: OpCopy})
	if x := wantCode(t, err, errs.PackageUntrusted); x.Details["signature_result"] != OutcomeExpired {
		t.Fatalf("details %v", x.Details)
	}

	// A modified manifest (digest and envelope digest updated, so only the
	// Ed25519 signature is wrong) does not verify.
	es := unzip(t, pkg)
	var digest string
	for i := range es {
		if es[i].name == ManifestName {
			raw, _ := canonjson.Decode(es[i].data, 0)
			m := raw.(map[string]any)
			m["package"].(map[string]any)["name"] = "Tampered"
			digest, _ = Digest(m)
			m["manifest_digest"] = digest
			es[i].data = manifestBytes(t, m)
		}
	}
	for i := range es {
		if es[i].name == SignatureName {
			raw, _ := canonjson.Decode(es[i].data, 0)
			m := raw.(map[string]any)
			m["manifest_digest"] = digest
			es[i].data = manifestBytes(t, m)
		}
	}
	_, err = src.validate(src.own(), rawZip(t, es...), ValidateInput{Operation: OpCopy})
	if x := wantCode(t, err, errs.PackageUntrusted); x.Details["signature_result"] != OutcomeInvalid {
		t.Fatalf("details %v", x.Details)
	}
	// An envelope whose digest disagrees with the manifest is malformed.
	es = unzip(t, pkg)
	for i := range es {
		if es[i].name == SignatureName {
			es[i].data = bytes.Replace(es[i].data, []byte(r.ManifestDigest), []byte(strings.Repeat("0", 64)), 1)
		}
	}
	_, err = src.validate(src.own(), rawZip(t, es...), ValidateInput{Operation: OpCopy})
	if x := wantCode(t, err, errs.PackageInvalid); x.Details["check"] != CheckSignature {
		t.Fatalf("details %v", x.Details)
	}
}

func TestImportAuthorization(t *testing.T) {
	src, a, _, _ := source(t)
	_, pkg := src.export(src.own(), ExportInput{ResourceIDs: []string{a.ResourceID}, IncludeRequiredDependencies: true})

	e := newEnv(t)
	// No import permission: the upload itself is refused.
	none := e.user()
	_, err := e.upload(none, pkg)
	wantCode(t, err, errs.PermissionDenied)

	// An agent with import but without create cannot validate a copy.
	ag := e.agent(e.owner, "resource.import")
	_, err = e.validate(ag, pkg, ValidateInput{Operation: OpCopy})
	wantCode(t, err, errs.PermissionDenied)

	// A user with import and create imports into its own scope only: no
	// permissions or ownership are inherited from the package.
	u := e.user("resource.import", "resource.create", "resource.read")
	_, out, err := e.importPkg(u, pkg, OpCopy, false)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := e.current(out.Resources[0].ResourceID)
	if r.OwnerPrincipalID != u.Subject.PrincipalID || r.Scope != "personal" || r.TrustLevel != "untrusted" {
		t.Fatalf("copied resource %+v", r)
	}
	stranger := e.user("resource.read")
	if e.res.Readable(ctx, e.db.Read(), stranger, r.ID) {
		t.Fatal("copy readable by another user")
	}

	// A validated import is bound to the principal that validated it.
	rep, err := e.validate(u, pkg, ValidateInput{Operation: OpCopy})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.commit(stranger, ImportInput{ValidatedImportID: rep.ValidatedImportID, Operation: OpCopy, ExpectedChanges: []Change{}})
	wantCode(t, err, errs.PackageInvalid)
	// ... and expires.
	e.clk.Advance(2 * time.Hour)
	_, err = e.commit(u, ImportInput{ValidatedImportID: rep.ValidatedImportID, Operation: OpCopy, ExpectedChanges: []Change{}})
	wantCode(t, err, errs.PackageInvalid)

	// install_update cannot claim an identifier owned by someone the
	// importer cannot see.
	f := newFx(t)
	hidden := e.create(e.own(), authored("Hidden", `[]`, `[]`), "")
	f.add(hidden.ResourceID, authored("Hijack", `[]`, `[]`))
	_, err = e.validate(u, f.bytes(nil), ValidateInput{Operation: OpInstallUpdate})
	wantCode(t, err, errs.ResourceIdentityConflict)

	// Another principal's transfer cannot be validated.
	id, err := e.upload(u, pkg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.pkgs.Validate(ctx, e.own(), ValidateInput{TransferID: id, Operation: OpCopy})
	wantCode(t, err, errs.TransferNotFound)
}

func TestExportRequiresAccessAndAttachments(t *testing.T) {
	src, a, b, _ := source(t)
	reader := src.user("resource.read")
	_, err := src.pkgs.Export(ctx, reader, owner(reader), ExportInput{ResourceIDs: []string{a.ResourceID}})
	if code(err) == "" {
		t.Fatal("export without access succeeded")
	}
	// Dependency inclusion is authorized too: the dependency must be
	// exportable, not just the selected resource.
	_, err = src.pkgs.Export(ctx, src.own(), owner(src.own()), ExportInput{ResourceIDs: []string{b.ResourceID, b.ResourceID}})
	wantCode(t, err, errs.APIInvalidRequest)
	// A missing attachment blob fails the export.
	_, ad := src.current(a.ResourceID)
	src.tx(func(tx *storage.Tx) error {
		return tx.SetBlobState(ctx, ad.Attachments[0].SHA256, "missing")
	})
	_, err = src.pkgs.Export(ctx, src.own(), owner(src.own()), ExportInput{ResourceIDs: []string{a.ResourceID}})
	wantCode(t, err, errs.BlobMissing)
	// Signing without a configured key.
	_, err = src.pkgs.Export(ctx, src.own(), owner(src.own()), ExportInput{ResourceIDs: []string{b.ResourceID}, Sign: true})
	wantCode(t, err, errs.APIFeatureUnavailable)
}
