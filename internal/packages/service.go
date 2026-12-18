package packages

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/semver"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
	"github.com/NMBR5sgit/Synlibra/internal/transfers"
)

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }

// Import operations (RPS §4.4).
const (
	OpCopy          = "copy"
	OpInstallUpdate = "install_update"
)

// Audit event types.
const (
	EventValidated = "package.validated"
	EventImported  = "package.imported"
	EventExported  = "package.exported"
)

// DefaultImportLifetime bounds how long a validated import may be committed.
const DefaultImportLifetime = time.Hour

// Service validates, imports and exports packages.
type Service struct {
	db             *storage.DB
	blobs          *blobs.Store
	res            *resources.Service
	xfer           *transfers.Service
	Limits         Limits
	ImportLifetime time.Duration
	// Signer is the local publisher signing key (nil: signing unavailable).
	Signer *Signer
}

// New returns a package service.
func New(db *storage.DB, store *blobs.Store, res *resources.Service, xfer *transfers.Service) *Service {
	return &Service{db: db, blobs: store, res: res, xfer: xfer, Limits: DefaultLimits, ImportLifetime: DefaultImportLifetime}
}

// pkgDoc is one validated packaged resource.
type pkgDoc struct {
	entry   ResourceEntry
	tree    map[string]any // authored tree (managed fields removed)
	doc     *resources.Document
	managed resources.Managed
}

// loaded is a fully validated package (RPS §12 phases 1-3 and trust).
type loaded struct {
	arch     *Archive
	manifest *Manifest
	tree     map[string]any
	files    map[string]FileEntry
	docs     []pkgDoc // dependency order: targets before dependents
	trust    Trust
	hash     string
	size     int64
}

// features reports whether a package may require a feature: exactly the
// features resource documents may require.
func (s *Service) features() func(string) bool { return s.res.Validator().Supports }

// Inspect validates an archive without consulting Core state other than the
// trust anchors: structure, limits, manifest, digest, inventory, integrity,
// every resource document and attachment reference, and internal ordering.
func (s *Service) inspect(ctx context.Context, q storage.Q, r io.ReaderAt, size int64) (*loaded, error) {
	a, err := Inspect(r, size, s.Limits)
	if err != nil {
		return nil, err
	}
	m, tree, err := ParseManifest(a.Manifest, s.Limits, s.features())
	if err != nil {
		return nil, err
	}
	files, err := CheckInventory(a, m)
	if err != nil {
		return nil, err
	}
	l := &loaded{arch: a, manifest: m, tree: tree, files: files}
	v := s.res.Validator()
	byID := map[string]*pkgDoc{}
	var docs []*pkgDoc
	for _, e := range m.Resources {
		b, err := a.Read(e.Path)
		if err != nil {
			return nil, err
		}
		raw, err := canonjson.Decode(b, s.Limits.JSONDepth)
		if err != nil {
			return nil, invalid(CheckResource, e.Path, "resource document is not strict JSON: "+err.Error())
		}
		d, mg, err := v.ParsePackaged(raw)
		if err != nil {
			return nil, invalid(CheckResource, e.Path, "resource document is invalid: "+detail(err))
		}
		if mg.ID != e.ResourceID || mg.RevisionID != e.RevisionID {
			return nil, invalid(CheckInventoryRule, e.Path, "resource identity differs from the resource inventory")
		}
		for i, at := range d.Attachments {
			f, ok := files[at.Path()]
			if !ok || f.Role != RoleAttachment || f.SHA256 != at.SHA256 || f.Size != at.Size {
				return nil, invalid(CheckInventoryRule, fmt.Sprintf("%s#attachments[%d]", e.Path, i), "attachment reference does not resolve to an inventoried file")
			}
		}
		pd := &pkgDoc{entry: e, tree: d.Tree, doc: d, managed: mg}
		docs = append(docs, pd)
		byID[e.ResourceID] = pd
	}
	order, err := topoOrder(docs, byID)
	if err != nil {
		return nil, err
	}
	l.docs = order
	ps, err := q.GetPolicyState(ctx)
	if err != nil {
		return nil, err
	}
	if l.trust, err = EvaluateTrust(ctx, q, a, m, tree, ps.OrganizationID, s.db.Clock().Now()); err != nil {
		return nil, err
	}
	return l, nil
}

// detail renders a wire error with its JSON path for reports.
func detail(err error) string {
	var e *errs.E
	if errors.As(err, &e) {
		if p, ok := e.Details["path"].(string); ok {
			return p + ": " + e.Message
		}
		return e.Message
	}
	return err.Error()
}

// topoOrder orders packaged resources so dependency targets and static
// members precede the resources that reference them; internal cycles are
// rejected.
func topoOrder(docs []*pkgDoc, byID map[string]*pkgDoc) ([]pkgDoc, error) {
	edges := map[string][]string{}
	indeg := map[string]int{}
	for _, d := range docs {
		indeg[d.entry.ResourceID] += 0
		targets := map[string]bool{}
		for _, dep := range d.doc.Dependencies {
			targets[dep.ResourceID] = true
		}
		for _, mb := range d.doc.Members {
			targets[mb.ResourceID] = true
		}
		for t := range targets {
			if _, internal := byID[t]; internal {
				edges[t] = append(edges[t], d.entry.ResourceID)
				indeg[d.entry.ResourceID]++
			}
		}
	}
	var ready []string
	for _, d := range docs {
		if indeg[d.entry.ResourceID] == 0 {
			ready = append(ready, d.entry.ResourceID)
		}
	}
	sort.Strings(ready)
	var out []pkgDoc
	for len(ready) > 0 {
		id := ready[0]
		ready = ready[1:]
		out = append(out, *byID[id])
		next := edges[id]
		sort.Strings(next)
		for _, n := range next {
			if indeg[n]--; indeg[n] == 0 {
				ready = append(ready, n)
			}
		}
	}
	if len(out) != len(docs) {
		return nil, errs.New(errs.ResourceDependencyCycle, "the package contains a dependency or membership cycle").
			WithDetails(map[string]any{"check": CheckDependency})
	}
	return out, nil
}

// openBlob opens a stored package for inspection.
func (s *Service) openBlob(sha string, size int64) (*os.File, error) {
	f, err := s.blobs.OpenBlob(sha)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || st.Size() != size {
		f.Close()
		return nil, errs.New(errs.BlobCorrupt, "stored package size changed")
	}
	return f, nil
}

// ValidateInput are package.validate parameters.
type ValidateInput struct {
	TransferID     string
	Operation      string
	Scope          string
	Activate       bool
	RequireTrusted bool
}

// Change is an expected install/update change (API §16.2 expected_changes).
type Change struct {
	ResourceID         string `json:"resource_id"`
	ExpectedRevisionID string `json:"expected_revision_id"`
}

// ItemReport describes the proposed handling of one packaged resource.
type ItemReport struct {
	OriginalResourceID       string   `json:"original_resource_id"`
	OriginalRevisionID       string   `json:"original_revision_id"`
	OriginalRevisionSequence int64    `json:"original_revision_sequence"`
	ResourceType             string   `json:"resource_type"`
	Name                     string   `json:"name"`
	Version                  string   `json:"version"`
	LocalResourceID          string   `json:"local_resource_id"`
	Change                   string   `json:"change"`
	ExpectedRevisionID       *string  `json:"expected_revision_id"`
	RequiredPermissions      []string `json:"required_permissions"`
}

// DependencyReport is the validation result of one dependency declaration.
type DependencyReport struct {
	ResourceID string `json:"resource_id"`
	TargetID   string `json:"target_resource_id"`
	Required   bool   `json:"required"`
	Internal   bool   `json:"internal"`
	Status     string `json:"status"`
}

// Report is the package.validate result (API §16.1).
type Report struct {
	ValidatedImportID   string             `json:"validated_import_id"`
	ExpiresAt           string             `json:"expires_at"`
	Operation           string             `json:"operation"`
	Scope               string             `json:"scope"`
	Activate            bool               `json:"activate"`
	Package             PackageInfo        `json:"package"`
	PackageSHA256       string             `json:"package_sha256"`
	ManifestDigest      string             `json:"manifest_digest"`
	Structure           string             `json:"structure"`
	FileIntegrity       string             `json:"file_integrity"`
	FileCount           int                `json:"file_count"`
	Signature           Trust              `json:"signature"`
	Resources           []ItemReport       `json:"resources"`
	Dependencies        []DependencyReport `json:"dependencies"`
	Warnings            []string           `json:"warnings"`
	RequiredPermissions []string           `json:"required_permissions"`
	ExpectedChanges     []Change           `json:"expected_changes"`
}

func validOp(op string) bool { return op == OpCopy || op == OpInstallUpdate }

func badParam(field string) error {
	return errs.New(errs.APIInvalidRequest, "The request parameters are invalid.").WithDetails(map[string]any{"field": field})
}

func optionsHash(op, scope string, activate, requireTrusted bool) string {
	b, _ := canonjson.Marshal(map[string]any{"operation": op, "scope": scope, "activate": activate, "require_trusted": requireTrusted})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// plan computes the proposed change of every packaged resource against
// current state and checks the caller's authority for it (RPS §12 phase 4).
// mapping fixes copy identities (nil: generate new ones).
func (s *Service) plan(ctx context.Context, q storage.Q, c resources.Caller, l *loaded, op, scope string, mapping map[string]string) ([]ItemReport, error) {
	out := make([]ItemReport, 0, len(l.docs))
	createChecked := false
	for _, d := range l.docs {
		it := ItemReport{OriginalResourceID: d.managed.ID, OriginalRevisionID: d.managed.RevisionID,
			OriginalRevisionSequence: d.managed.RevisionSequence, ResourceType: d.doc.Type, Name: d.doc.Name, Version: d.doc.Version}
		if op == OpCopy {
			it.Change, it.LocalResourceID = "create", mapping[d.managed.ID]
			if it.LocalResourceID == "" {
				it.LocalResourceID = ids.New()
			}
		} else {
			it.LocalResourceID = d.managed.ID
			existing, err := q.GetResource(ctx, d.managed.ID)
			if err != nil {
				return nil, err
			}
			if existing == nil {
				it.Change = "create"
			} else {
				if !s.res.Readable(ctx, q, c, existing.ID) {
					// The identifier belongs to a resource this caller cannot
					// see; it can be neither updated nor re-created.
					return nil, errs.New(errs.ResourceIdentityConflict, "a packaged resource identifier is already in use").
						WithDetails(map[string]any{"resource_id": d.managed.ID})
				}
				if existing.Type != d.doc.Type {
					return nil, invalid(CheckResource, d.entry.Path, "the local resource with this identifier has a different type")
				}
				if err := s.res.Require(ctx, q, c, authorization.Request{Permission: "resource.revise", ResourceID: existing.ID}); err != nil {
					return nil, err
				}
				it.Change, it.ExpectedRevisionID = "update", existing.CurrentRevisionID
				it.RequiredPermissions = []string{"resource.revise"}
			}
		}
		if it.Change == "create" {
			if !createChecked {
				if err := s.res.RequireCreate(ctx, q, c, scope); err != nil {
					return nil, err
				}
				createChecked = true
			}
			it.RequiredPermissions = []string{"resource.create"}
		}
		out = append(out, it)
	}
	return out, nil
}

func (s *Service) requireImport(ctx context.Context, q storage.Q, c resources.Caller) error {
	hs, err := s.res.HumanScope(ctx, q, c)
	if err != nil {
		return err
	}
	return s.res.Require(ctx, q, c, authorization.Request{Permission: "resource.import", Scope: hs})
}

// Validate validates an uploaded package without modifying resources and
// records a validated import that package.import can commit (API §16.1).
func (s *Service) Validate(ctx context.Context, c resources.Caller, in ValidateInput) (*Report, error) {
	if !validOp(in.Operation) {
		return nil, badParam("operation")
	}
	if in.Scope == "" {
		in.Scope = "personal"
	}
	if in.Scope != "personal" && in.Scope != "local_shared" && in.Scope != "organization" {
		return nil, badParam("scope")
	}
	q := s.db.Read()
	if err := s.requireImport(ctx, q, c); err != nil {
		return nil, err
	}
	x, err := s.xfer.Finished(ctx, q, c.Subject, in.TransferID, transfers.PurposePackage)
	if err != nil {
		return nil, err
	}
	f, err := s.openBlob(*x.SourceBlob, x.ContentSize)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	l, err := s.inspect(ctx, q, f, x.ContentSize)
	if err != nil {
		return nil, err
	}
	l.hash, l.size = *x.SourceBlob, x.ContentSize
	if l.trust.Rejected() {
		return nil, errs.New(errs.PackageUntrusted, "the package signature is "+l.trust.Result).
			WithDetails(map[string]any{"check": CheckSignature, "signature_result": l.trust.Result})
	}
	if in.RequireTrusted && l.trust.Result != OutcomeTrusted {
		return nil, errs.New(errs.PackageUntrusted, "the package is not signed by a trusted publisher key").
			WithDetails(map[string]any{"check": CheckSignature, "signature_result": l.trust.Result})
	}
	items, err := s.plan(ctx, q, c, l, in.Operation, in.Scope, nil)
	if err != nil {
		return nil, err
	}
	rep := &Report{Operation: in.Operation, Scope: in.Scope, Activate: in.Activate, Package: l.manifest.Package,
		PackageSHA256: l.hash, ManifestDigest: l.manifest.ManifestDigest, Structure: "valid", FileIntegrity: "valid",
		FileCount: len(l.manifest.Files), Signature: l.trust, Resources: items, Dependencies: []DependencyReport{},
		Warnings: []string{}, ExpectedChanges: []Change{}}
	perms := map[string]bool{"resource.import": true}
	if in.Activate {
		perms["resource.activate"] = true
	}
	for _, it := range items {
		for _, p := range it.RequiredPermissions {
			perms[p] = true
		}
		if it.Change == "update" && it.ExpectedRevisionID != nil {
			rep.ExpectedChanges = append(rep.ExpectedChanges, Change{ResourceID: it.LocalResourceID, ExpectedRevisionID: *it.ExpectedRevisionID})
		}
	}
	for p := range perms {
		rep.RequiredPermissions = append(rep.RequiredPermissions, p)
	}
	sort.Strings(rep.RequiredPermissions)
	internal := map[string]bool{}
	for _, d := range l.docs {
		internal[d.managed.ID] = true
	}
	for _, d := range l.docs {
		for _, dep := range d.doc.Dependencies {
			dr := DependencyReport{ResourceID: d.managed.ID, TargetID: dep.ResourceID, Required: dep.Required, Internal: internal[dep.ResourceID]}
			if dr.Internal {
				dr.Status = "internal"
			} else {
				dr.Status = s.res.Resolve(ctx, q, c, []resources.Dependency{dep})[0].Status
				if dep.Required && dr.Status != resources.StatusResolved {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("required external dependency %s of %s is %s; the resource cannot be activated until it resolves", dep.ResourceID, d.managed.ID, dr.Status))
				}
			}
			rep.Dependencies = append(rep.Dependencies, dr)
		}
	}
	if l.trust.Result != OutcomeTrusted {
		rep.Warnings = append(rep.Warnings, "the package is not signed by a trusted key; imported resources are untrusted and cannot be effective Tier 1")
	}
	now := s.db.Clock().Now()
	rep.ExpiresAt = clock.Format(now.Add(s.ImportLifetime))
	rep.ValidatedImportID = ids.NewAt(now)
	body, err := json.Marshal(rep)
	if err != nil {
		return nil, errs.Wrap(errs.SystemInternal, "", err)
	}
	reportJSON, oh := string(body), optionsHash(in.Operation, in.Scope, in.Activate, in.RequireTrusted)
	err = s.db.WithTx(ctx, func(tx *storage.Tx) error {
		if err := tx.InsertImportJob(ctx, &storage.ImportJob{ID: rep.ValidatedImportID, PackageHash: l.hash, Source: "transfer:" + x.ID,
			Operation: in.Operation, Status: "validated", ValidationReportJSON: &reportJSON, CreatedBy: c.Subject.PrincipalID,
			AgentInstanceID: agentOf(c), PackageBlob: x.SourceBlob, OptionsHash: &oh, ExpiresAt: &rep.ExpiresAt}); err != nil {
			return err
		}
		return s.audit(ctx, tx, c, EventValidated, "import_job", rep.ValidatedImportID, map[string]any{"package_id": l.manifest.Package.ID,
			"package_sha256": l.hash, "manifest_digest": l.manifest.ManifestDigest, "operation": in.Operation,
			"signature_result": l.trust.Result, "resource_count": int64(len(items))})
	})
	if err != nil {
		return nil, err
	}
	return rep, nil
}

func agentOf(c resources.Caller) *string {
	if c.Subject.AgentInstanceID == "" {
		return nil
	}
	a := c.Subject.AgentInstanceID
	return &a
}

func (s *Service) audit(ctx context.Context, tx *storage.Tx, c resources.Caller, event, targetType, id string, details map[string]any) error {
	var corr *string
	if c.CorrelationID != "" {
		corr = &c.CorrelationID
	}
	pid, mid := c.Subject.PrincipalID, c.Subject.MachineID
	return tx.AppendAudit(ctx, &storage.AuditEvent{EventType: event, ActorPrincipalID: &pid, MachineID: &mid,
		AgentInstanceID: agentOf(c), TargetType: &targetType, TargetID: &id, Result: "success", CorrelationID: corr, Details: details})
}

// ImportInput are package.import parameters.
type ImportInput struct {
	ValidatedImportID string
	Operation         string
	ExpectedChanges   []Change
}

// Prepared is an import whose package has been re-validated and whose
// attachments are staged in managed storage, ready to commit.
type Prepared struct {
	job      *storage.ImportJob
	report   *Report
	l        *loaded
	in       ImportInput
	finished bool
}

// Prepare re-validates the package of a validated import and stages its
// attachment blobs outside any database transaction (RPS §12 phase 6 "Stage
// blobs"). A job that is already committed is returned as such, so an
// idempotent retry can still return its recorded outcome.
func (s *Service) Prepare(ctx context.Context, c resources.Caller, in ImportInput) (*Prepared, error) {
	if !ids.IsV7(in.ValidatedImportID) {
		return nil, badParam("validated_import_id")
	}
	if !validOp(in.Operation) {
		return nil, badParam("operation")
	}
	q := s.db.Read()
	j, err := q.GetImportJob(ctx, in.ValidatedImportID)
	if err != nil {
		return nil, err
	}
	agent := ""
	if j != nil && j.AgentInstanceID != nil {
		agent = *j.AgentInstanceID
	}
	if j == nil || j.CreatedBy != c.Subject.PrincipalID || agent != c.Subject.AgentInstanceID || j.PackageBlob == nil || j.ValidationReportJSON == nil {
		return nil, errs.New(errs.PackageInvalid, "validated import not found").WithDetails(map[string]any{"check": "validated_import"})
	}
	p := &Prepared{job: j, in: in}
	if j.Status == "committed" {
		p.finished = true
		return p, nil
	}
	if j.Status != "validated" {
		return nil, errs.New(errs.PackageInvalid, "the validated import is no longer applicable").WithDetails(map[string]any{"check": "validated_import"})
	}
	if exp, err := clock.Parse(*j.ExpiresAt); err != nil || !s.db.Clock().Now().Before(exp) {
		return nil, errs.New(errs.PackageInvalid, "the validated import has expired; validate the package again").WithDetails(map[string]any{"check": "validated_import"})
	}
	if j.Operation != in.Operation {
		return nil, errs.New(errs.PackageInvalid, "the operation differs from the validated operation").WithDetails(map[string]any{"check": "validated_import", "field": "operation"})
	}
	var rep Report
	if err := json.Unmarshal([]byte(*j.ValidationReportJSON), &rep); err != nil {
		return nil, errs.Wrap(errs.SystemInternal, "stored validation report is unreadable", err)
	}
	p.report = &rep
	blob, err := q.GetBlob(ctx, *j.PackageBlob)
	if err != nil {
		return nil, err
	}
	if blob == nil {
		return nil, errs.New(errs.BlobMissing, "the validated package is no longer stored")
	}
	f, err := s.openBlob(blob.SHA256, blob.SizeBytes)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if p.l, err = s.inspect(ctx, q, f, blob.SizeBytes); err != nil {
		return nil, err
	}
	p.l.hash, p.l.size = blob.SHA256, blob.SizeBytes
	if p.l.trust.Rejected() || p.l.trust.Result != rep.Signature.Result {
		// Trust changed since validation (for example a key was revoked).
		return nil, errs.New(errs.PackageUntrusted, "the package trust evaluation changed since validation").
			WithDetails(map[string]any{"check": CheckSignature, "signature_result": p.l.trust.Result})
	}
	staged := map[string]bool{}
	for _, d := range p.l.docs {
		for _, at := range d.doc.Attachments {
			if staged[at.SHA256] {
				continue
			}
			rc, size, err := p.l.arch.Open(at.Path())
			if err != nil {
				return nil, err
			}
			_, _, err = s.blobs.Put(rc, at.SHA256, size, s.Limits.FileSize)
			rc.Close()
			if err != nil {
				return nil, invalid(CheckIntegrity, at.Path(), "attachment cannot be staged: "+detail(err))
			}
			staged[at.SHA256] = true
		}
	}
	return p, nil
}

// ItemResult is the outcome for one imported resource.
type ItemResult struct {
	OriginalResourceID string `json:"original_resource_id"`
	ResourceID         string `json:"resource_id"`
	RevisionID         string `json:"revision_id"`
	RevisionSequence   int64  `json:"revision_sequence"`
	Created            bool   `json:"created"`
	LifecycleState     string `json:"lifecycle_state"`
	TrustLevel         string `json:"trust_level"`
	EffectiveTier      int    `json:"effective_tier"`
}

// ImportResult is the package.import result.
type ImportResult struct {
	ImportID       string       `json:"import_id"`
	PackageID      string       `json:"package_id"`
	Operation      string       `json:"operation"`
	Signature      Trust        `json:"signature"`
	Resources      []ItemResult `json:"resources"`
	ChangeSequence int64        `json:"change_sequence"`
}

// Commit applies a prepared import in the caller's transaction: every
// resource, revision, dependency, provenance record, lifecycle change and
// audit event commits together or not at all (RPS §12 phase 6).
func (s *Service) Commit(ctx context.Context, tx *storage.Tx, c resources.Caller, p *Prepared) (*ImportResult, error) {
	if p.finished {
		return nil, errs.New(errs.PackageInvalid, "the validated import was already committed").WithDetails(map[string]any{"check": "validated_import"})
	}
	if err := tx.SetImportJobStatus(ctx, p.job.ID, "validated", "committed"); err != nil {
		return nil, err
	}
	if err := s.requireImport(ctx, tx.Q, c); err != nil {
		return nil, err
	}
	rep, l := p.report, p.l
	mapping := map[string]string{}
	for _, it := range rep.Resources {
		mapping[it.OriginalResourceID] = it.LocalResourceID
	}
	items, err := s.plan(ctx, tx.Q, c, l, rep.Operation, rep.Scope, mapping)
	if err != nil {
		return nil, err
	}
	// The caller must confirm exactly the updates that will happen now
	// (RPS §4.4: no silent replacement; expected revision checked).
	want := map[string]string{}
	for _, ch := range p.in.ExpectedChanges {
		want[ch.ResourceID] = ch.ExpectedRevisionID
	}
	got := map[string]string{}
	for _, it := range items {
		if it.Change == "update" && it.ExpectedRevisionID != nil {
			got[it.LocalResourceID] = *it.ExpectedRevisionID
		}
	}
	if len(want) != len(p.in.ExpectedChanges) || !sameChanges(want, got) {
		return nil, errs.New(errs.PackageInvalid, "expected_changes does not match the changes this import would make").
			WithDetails(map[string]any{"check": "expected_changes", "expected_changes": changeList(got)})
	}
	for _, d := range l.docs {
		for _, at := range d.doc.Attachments {
			if err := tx.UpsertBlob(ctx, at.SHA256, at.Size, at.MediaType); err != nil {
				return nil, err
			}
		}
	}
	idMap, revs := map[string]string{}, map[string]string{}
	if rep.Operation == OpCopy {
		idMap = mapping
	}
	v := s.res.Validator()
	reason := fmt.Sprintf("package import %s (%s %s)", p.job.ID, l.manifest.Package.Name, l.manifest.Package.Version)
	if len([]rune(reason)) > 1024 {
		reason = "package import " + p.job.ID
	}
	out := &ImportResult{ImportID: p.job.ID, PackageID: l.manifest.Package.ID, Operation: rep.Operation, Signature: l.trust}
	type written struct {
		res *resources.ImportResult
		doc *resources.Document
	}
	var done []written
	for i, d := range l.docs {
		tree, err := resources.Remap(d.tree, idMap, revs)
		if err != nil {
			return nil, err
		}
		doc, err := v.Parse(tree)
		if err != nil {
			return nil, invalid(CheckResource, d.entry.Path, "remapped resource document is invalid: "+detail(err))
		}
		item := resources.ImportItem{ResourceID: items[i].LocalResourceID, Document: doc, Scope: rep.Scope, Trust: l.trust.TrustLevel,
			ChangeReason: reason, Details: map[string]any{"import_job_id": p.job.ID, "package_id": l.manifest.Package.ID,
				"original_resource_id": d.managed.ID, "original_revision_id": d.managed.RevisionID, "operation": rep.Operation}}
		if items[i].Change == "update" {
			existing, err := tx.GetResource(ctx, items[i].LocalResourceID)
			if err != nil {
				return nil, err
			}
			item.Existing, item.ExpectedRevisionID = existing, *items[i].ExpectedRevisionID
		}
		r, err := s.res.Import(ctx, tx, c, item)
		if err != nil {
			return nil, err
		}
		revs[d.managed.RevisionID] = r.RevisionID
		pr := &storage.Provenance{RevisionID: r.RevisionID, ResourceID: r.ResourceID, ImportJobID: p.job.ID, Operation: rep.Operation,
			PackageID: l.manifest.Package.ID, PackageVersion: l.manifest.Package.Version, PublisherID: l.manifest.Package.Publisher.ID,
			OriginalResourceID: d.managed.ID, OriginalRevisionID: d.managed.RevisionID, OriginalRevisionSequence: d.managed.RevisionSequence,
			PackageHash: l.hash, ManifestDigest: l.manifest.ManifestDigest, SignatureKeyID: l.trust.KeyID,
			SignatureResult: provenanceResult(l.trust.Result), TrustDecision: l.trust.TrustLevel, ImportedBy: c.Subject.PrincipalID,
			AgentInstanceID: agentOf(c)}
		if err := tx.InsertProvenance(ctx, pr); err != nil {
			return nil, err
		}
		done = append(done, written{r, doc})
	}
	// Activation invariant for updated active resources, then requested
	// activation of new resources, both after every item is written.
	for i, w := range done {
		if !w.res.Created && resources.UsableState(w.res.LifecycleState) {
			if err := s.res.CheckActivation(ctx, tx.Q, c, w.doc); err != nil {
				return nil, err
			}
		}
		if w.res.Created && rep.Activate {
			if err := s.res.Activate(ctx, tx, c, w.res.ResourceID, w.res.RevisionID, w.doc); err != nil {
				return nil, err
			}
			done[i].res.LifecycleState = "active"
		}
	}
	for _, w := range done {
		out.Resources = append(out.Resources, ItemResult{OriginalResourceID: originalOf(rep, w.res.ResourceID), ResourceID: w.res.ResourceID,
			RevisionID: w.res.RevisionID, RevisionSequence: w.res.RevisionSequence, Created: w.res.Created,
			LifecycleState: w.res.LifecycleState, TrustLevel: w.res.TrustLevel, EffectiveTier: w.res.EffectiveTier})
	}
	gen, _, err := tx.Generations(ctx)
	if err != nil {
		return nil, err
	}
	var corr *string
	if c.CorrelationID != "" {
		corr = &c.CorrelationID
	}
	if out.ChangeSequence, err = tx.AppendChange(ctx, "package_import", p.job.ID, "created", gen, corr); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, c, EventImported, "import_job", p.job.ID, map[string]any{"package_id": l.manifest.Package.ID,
		"package_version": l.manifest.Package.Version, "publisher_id": l.manifest.Package.Publisher.ID, "package_sha256": l.hash,
		"manifest_digest": l.manifest.ManifestDigest, "operation": rep.Operation, "signature_result": l.trust.Result,
		"trust_level": l.trust.TrustLevel, "resource_count": int64(len(done))}); err != nil {
		return nil, err
	}
	return out, nil
}

func originalOf(rep *Report, local string) string {
	for _, it := range rep.Resources {
		if it.LocalResourceID == local {
			return it.OriginalResourceID
		}
	}
	return local
}

func provenanceResult(r string) string {
	if r == OutcomeUnknownKey {
		return OutcomeUnsigned
	}
	return r
}

func sameChanges(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func changeList(m map[string]string) []any {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]any, len(keys))
	for i, k := range keys {
		out[i] = map[string]any{"resource_id": k, "expected_revision_id": m[k]}
	}
	return out
}

// ExportInput are package.export parameters.
type ExportInput struct {
	ResourceIDs                 []string
	IncludeRequiredDependencies bool
	Sign                        bool
	Name                        string
	Version                     string
	Publisher                   *Publisher
}

// ExportResult is the package.export result. The archive is read through
// the returned download transfer.
type ExportResult struct {
	TransferID           string          `json:"transfer_id"`
	MaximumChunkSize     int             `json:"maximum_chunk_size"`
	ExpiresAt            string          `json:"expires_at"`
	PackageID            string          `json:"package_id"`
	PackageSHA256        string          `json:"package_sha256"`
	ContentSize          int64           `json:"content_size"`
	ManifestDigest       string          `json:"manifest_digest"`
	Signed               bool            `json:"signed"`
	Resources            []ResourceEntry `json:"resources"`
	ExternalDependencies []Change        `json:"external_dependencies"`
}

// MaxExportResources bounds one export.
const MaxExportResources = 2000

type exportDoc struct {
	res  *storage.Resource
	rev  *storage.Revision
	doc  *resources.Document
	body []byte
}

// Export builds a self-contained package of the selected resources (RPS
// §14). Every selected resource and every included dependency must be
// readable and exportable by the caller; required dependencies that are not
// included are reported as external. The archive is reopened and validated
// before success is reported.
func (s *Service) Export(ctx context.Context, c resources.Caller, owner transfers.Owner, in ExportInput) (*ExportResult, error) {
	if len(in.ResourceIDs) == 0 || len(in.ResourceIDs) > MaxExportResources {
		return nil, badParam("resource_ids")
	}
	seen := map[string]bool{}
	for _, id := range in.ResourceIDs {
		if !resources.IsUUIDv7(id) || seen[id] {
			return nil, badParam("resource_ids")
		}
		seen[id] = true
	}
	info := PackageInfo{Name: in.Name, Version: in.Version, Publisher: Publisher{ID: "synlibra.local", Name: "Local Synlibra export"}}
	if info.Name == "" {
		info.Name = "Synlibra export"
	}
	if len([]rune(info.Name)) > 256 {
		return nil, badParam("package.name")
	}
	if info.Version == "" {
		info.Version = "1.0.0"
	}
	if !semver.Valid(info.Version) || len(info.Version) > 128 {
		return nil, badParam("package.version")
	}
	if in.Publisher != nil {
		if n := len([]rune(in.Publisher.ID)); n < 1 || n > 128 {
			return nil, badParam("package.publisher.id")
		}
		if n := len([]rune(in.Publisher.Name)); n < 1 || n > 256 {
			return nil, badParam("package.publisher.name")
		}
		info.Publisher = *in.Publisher
	}
	if in.Sign {
		// An adapter cannot use a key it does not control (API §16.3): the
		// local signing key signs only for the person directly.
		if c.Subject.AgentInstanceID != "" {
			return nil, errs.New(errs.PermissionDenied, "agents cannot request package signing").WithDetails(map[string]any{"reason_code": "AUTHZ.SIGNING_REQUIRES_PERSON"})
		}
		if s.Signer == nil {
			return nil, errs.New(errs.APIFeatureUnavailable, "no local package signing key is configured").WithDetails(map[string]any{"feature": "package.signing"})
		}
		if in.Publisher != nil && in.Publisher.ID != s.Signer.PublisherID {
			return nil, badParam("package.publisher.id")
		}
		info.Publisher = Publisher{ID: s.Signer.PublisherID, Name: s.Signer.PublisherName}
	}
	var docs []*exportDoc
	var external []Change
	err := s.db.ReadTx(ctx, func(q storage.Q) error {
		var err error
		docs, external, err = s.collect(ctx, q, c, in.ResourceIDs, in.IncludeRequiredDependencies)
		return err
	})
	if err != nil {
		return nil, err
	}
	var files []BuildFile
	var entries []ResourceEntry
	feats := map[string]bool{}
	minCore := "1.0.0"
	attached := map[string]bool{}
	for _, d := range docs {
		path := "resources/" + d.res.ID + "/resource.json"
		bf := BytesFile(path, RoleResource, d.body)
		files = append(files, bf)
		entries = append(entries, ResourceEntry{ResourceID: d.res.ID, RevisionID: d.rev.ID, Path: path, SHA256: bf.SHA256})
		if comp, ok := d.doc.Tree["resource"].(map[string]any)["compatibility"].(map[string]any); ok {
			if mv, ok := comp["minimum_core_version"].(string); ok {
				if n, valid := semver.CompareStrings(mv, minCore); valid && n > 0 {
					minCore = mv
				}
			}
			if rf, ok := comp["required_features"].([]any); ok {
				for _, f := range rf {
					if fs, ok := f.(string); ok {
						feats[fs] = true
					}
				}
			}
		}
		for _, at := range d.doc.Attachments {
			if attached[at.SHA256] {
				continue
			}
			attached[at.SHA256] = true
			sha := at.SHA256
			files = append(files, BuildFile{Path: at.Path(), Role: RoleAttachment, Size: at.Size, SHA256: sha,
				Open: func() (io.ReadCloser, error) { return s.blobs.OpenBlob(sha) }})
		}
	}
	now := s.db.Clock().Now()
	info.ID, info.CreatedAt, info.MinimumCoreVersion = ids.NewAt(now), clock.Format(now), minCore
	info.RequiredFeatures = []string{}
	for f := range feats {
		info.RequiredFeatures = append(info.RequiredFeatures, f)
	}
	sort.Strings(info.RequiredFeatures)
	manifest, digest, err := BuildManifest(info, entries, files)
	if err != nil {
		return nil, errs.Wrap(errs.SystemInternal, "manifest cannot be built", err)
	}
	var sig []byte
	if in.Sign {
		if sig, err = s.Signer.Sign(manifest, digest); err != nil {
			return nil, errs.Wrap(errs.SystemInternal, "manifest cannot be signed", err)
		}
	}
	tmp, err := os.CreateTemp(filepath.Join(s.blobs.Root(), "tmp"), "export-*.synpkg")
	if err != nil {
		return nil, errs.Wrap(errs.DBIOFailure, "export file cannot be created", err)
	}
	defer func() { tmp.Close(); os.Remove(tmp.Name()) }()
	if err := WriteArchive(tmp, manifest, sig, files); err != nil {
		var e *errs.E
		if errors.As(err, &e) {
			return nil, err
		}
		return nil, errs.Wrap(errs.DBIOFailure, "package archive cannot be written", err)
	}
	size, err := tmp.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, errs.Wrap(errs.DBIOFailure, "", err)
	}
	if err := s.verifyExport(ctx, tmp, size, sig != nil); err != nil {
		return nil, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return nil, errs.Wrap(errs.DBIOFailure, "", err)
	}
	sha, _, err := s.blobs.Put(tmp, "", size, s.Limits.CompressedSize)
	if err != nil {
		return nil, err
	}
	out := &ExportResult{PackageID: info.ID, PackageSHA256: sha, ContentSize: size, ManifestDigest: digest, Signed: sig != nil,
		Resources: entries, ExternalDependencies: external}
	if out.ExternalDependencies == nil {
		out.ExternalDependencies = []Change{}
	}
	err = s.db.WithTx(ctx, func(tx *storage.Tx) error {
		if err := tx.UpsertBlob(ctx, sha, size, transfers.PackageMediaType); err != nil {
			return err
		}
		b, err := s.xfer.CreateDownload(ctx, tx, owner, sha, size, transfers.PackageMediaType, transfers.PurposePackageExport)
		if err != nil {
			return err
		}
		out.TransferID, out.MaximumChunkSize, out.ExpiresAt = b.TransferID, b.MaximumChunkSize, b.ExpiresAt
		ridList := make([]any, len(entries))
		for i, e := range entries {
			ridList[i] = e.ResourceID
		}
		return s.audit(ctx, tx, c, EventExported, "package", info.ID, map[string]any{"package_sha256": sha, "manifest_digest": digest,
			"signed": sig != nil, "resource_ids": ridList, "include_required_dependencies": in.IncludeRequiredDependencies})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// collect resolves the export set: the selection plus, when requested,
// required dependencies and required static members, transitively.
func (s *Service) collect(ctx context.Context, q storage.Q, c resources.Caller, selected []string, include bool) ([]*exportDoc, []Change, error) {
	v := s.res.Validator()
	byID := map[string]*exportDoc{}
	var order []string
	queue := append([]string{}, selected...)
	var external []Change
	extSeen := map[string]bool{}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if byID[id] != nil {
			continue
		}
		if len(byID) >= MaxExportResources {
			return nil, nil, errs.New(errs.PackageInvalid, "the export exceeds the resource limit").WithDetails(map[string]any{"check": CheckLimits})
		}
		for _, perm := range []string{"resource.read", "resource.export"} {
			if err := s.res.Require(ctx, q, c, authorization.Request{Permission: perm, ResourceID: id}); err != nil {
				return nil, nil, err
			}
		}
		res, err := q.GetResource(ctx, id)
		if err != nil {
			return nil, nil, err
		}
		if res == nil || res.CurrentRevisionID == nil {
			return nil, nil, errs.New(errs.ResourceNotFound, "")
		}
		rev, err := q.GetRevision(ctx, *res.CurrentRevisionID)
		if err != nil {
			return nil, nil, err
		}
		if rev == nil || rev.ContentJSON == nil {
			return nil, nil, errs.New(errs.ResourceRevisionNotFound, "")
		}
		doc, err := v.ParseStored(*rev.ContentJSON)
		if err != nil {
			return nil, nil, err
		}
		for _, at := range doc.Attachments {
			b, err := q.GetBlob(ctx, at.SHA256)
			if err != nil {
				return nil, nil, err
			}
			if b == nil || b.StorageState != "available" || !s.blobs.Exists(at.SHA256) {
				return nil, nil, errs.New(errs.BlobMissing, "an attachment of a selected resource is not available").
					WithDetails(map[string]any{"resource_id": id, "sha256": at.SHA256})
			}
		}
		full := resources.Render(doc.Tree, resources.Managed{ID: res.ID, RevisionID: rev.ID, RevisionSequence: rev.Sequence,
			CreatedAt: res.CreatedAt, UpdatedAt: rev.CreatedAt})
		body, err := canonjson.Marshal(full)
		if err != nil {
			return nil, nil, errs.Wrap(errs.SystemInternal, "", err)
		}
		byID[id] = &exportDoc{res: res, rev: rev, doc: doc, body: body}
		order = append(order, id)
		var required []string
		for _, dep := range doc.Dependencies {
			if dep.Required {
				required = append(required, dep.ResourceID)
			}
		}
		for _, m := range doc.Members {
			if m.Required {
				required = append(required, m.ResourceID)
			}
		}
		for _, t := range required {
			if include {
				queue = append(queue, t)
			} else if !extSeen[t] && !contains(selected, t) {
				extSeen[t] = true
				external = append(external, Change{ResourceID: t})
			}
		}
	}
	out := make([]*exportDoc, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id])
	}
	sort.Slice(external, func(i, j int) bool { return external[i].ResourceID < external[j].ResourceID })
	return out, external, nil
}

func contains(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

// verifyExport reopens the finished archive and validates it as a receiver
// would (RPS §14 step 11), including the signature against the signing key.
func (s *Service) verifyExport(ctx context.Context, f *os.File, size int64, signed bool) error {
	fail := func(err error) error {
		return errs.New(errs.PackageInvalid, "the exported package failed self-validation: "+detail(err))
	}
	a, err := Inspect(f, size, s.Limits)
	if err != nil {
		return fail(err)
	}
	m, tree, err := ParseManifest(a.Manifest, s.Limits, s.features())
	if err != nil {
		return fail(err)
	}
	if _, err := CheckInventory(a, m); err != nil {
		return fail(err)
	}
	v := s.res.Validator()
	for _, e := range m.Resources {
		b, err := a.Read(e.Path)
		if err != nil {
			return fail(err)
		}
		raw, err := canonjson.Decode(b, s.Limits.JSONDepth)
		if err != nil {
			return fail(err)
		}
		if _, _, err := v.ParsePackaged(raw); err != nil {
			return fail(err)
		}
	}
	if signed {
		_, sig, err := ParseEnvelope(a.Signature, m.ManifestDigest)
		if err != nil {
			return fail(err)
		}
		in, err := SigningInput(tree)
		if err != nil {
			return fail(err)
		}
		if !ed25519Verify(s.Signer, in, sig) {
			return fail(errors.New("signature does not verify"))
		}
	}
	return nil
}
