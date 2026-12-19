package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/packages"
	"github.com/NMBR5sgit/Synlibra/internal/policy"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	orgsync "github.com/NMBR5sgit/Synlibra/internal/sync"
)

// TestEnrollAndSyncEndToEnd drives a real Core instance through enrollment
// and a synchronization cycle against a TLS reference service.
func TestEnrollAndSyncEndToEnd(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	// Standalone: no synchronization, no network, no state.
	if s, err := inst.Syncer(ctx, "1.2.0", nil); s != nil || err != nil {
		t.Fatalf("standalone syncer: %v %v", s, err)
	}
	inst.SyncLoop(ctx, "1.2.0", time.Millisecond, nil) // returns immediately

	tenant := ids.New()
	paths := map[string]int{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths[r.URL.Path]++
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sync/v1/enroll":
			_ = json.NewEncoder(w).Encode(map[string]any{"tenant_id": tenant, "credential": "cred-1", "subscription_state": "active"})
		case "/sync/v1/policy/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{"sequence": 0, "policy_bundle_id": "", "subscription_state": "active"})
		case "/sync/v1/audit/batch":
			var b orgsync.AuditBatch
			_ = json.NewDecoder(r.Body).Decode(&b)
			_ = json.NewEncoder(w).Encode(map[string]any{"batch_id": b.BatchID, "highest_contiguous_sequence": b.LastSequence, "durably_stored": true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"subscription_state": "active"})
		}
	}))
	defer srv.Close()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	inv := &orgsync.Invite{InvitationID: ids.New(), TenantID: tenant, SyncURL: srv.URL, Token: "t", ExpiresAt: "2099-01-01T00:00:00.000Z",
		PolicyKeys: []orgsync.PolicyKey{{KeyID: "k1", PublicKey: base64.StdEncoding.EncodeToString(pub), ValidFrom: "2026-01-01T00:00:00.000Z"}}}
	value, _ := orgsync.EncodeInvite(inv)

	if err := inst.Enroll(ctx, "not an invitation", "1.2.0", srv.Client()); errs.CodeOf(err) != errs.SyncEnrollment {
		t.Fatalf("garbage invitation: %v", err)
	}
	if err := inst.Enroll(ctx, value, "1.2.0", srv.Client()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, "machine-credential")); err != nil {
		t.Fatalf("credential file: %v", err)
	}
	s, err := inst.Syncer(ctx, "1.2.0", srv.Client())
	if err != nil || s == nil {
		t.Fatalf("syncer: %v %v", s, err)
	}
	res, err := s.Once(ctx)
	if err != nil || res.AuditUploaded == 0 || paths["/sync/v1/heartbeat"] != 1 {
		t.Fatalf("cycle: %+v %v %v", res, err, paths)
	}
	// An enrolled installation that lost its credential reports it, never guesses.
	if err := os.Remove(filepath.Join(cfg.DataDir, "machine-credential")); err != nil {
		t.Fatal(err)
	}
	if _, err := inst.Syncer(ctx, "1.2.0", nil); errs.CodeOf(err) != errs.SyncAuthFailed {
		t.Fatalf("missing credential: %v", err)
	}
}

// --- organization package install (R-25) ---

const orgStamp = "2026-12-18T12:00:00.000Z"

// orgFactDoc is a minimal resource document for the organization package
// fixtures: one fact resource with no dependencies or attachments.
const orgFactDoc = `{"format":"synlibra.resource","format_version":"1.0.0","resource":{"type":"fact","name":"Org fact",
	"description":"A concise description.","version":"1.0.0","publisher":{"id":"org.publisher","name":"Org Publisher"},
	"tags":["org"],"license":{"spdx":"MIT","url":null},
	"compatibility":{"minimum_core_version":"1.0.0","maximum_core_version":null,"required_features":[]}},
	"dependencies":[],"attachments":[],"payload":{"fact":{"fact_id":"example.product.default_timeout","value":30,"value_type":"integer","unit":"seconds",
	"description":"Default timeout.","validity":{"effective_from":null,"effective_until":null}}}}`

// buildOrgPackage builds one signed organization package containing a single
// fact resource with the given identifier, through the production builder
// (the same code paths a Dashboard publisher uses).
func buildOrgPackage(t *testing.T, keyID string, priv ed25519.PrivateKey, resID string, sign bool) []byte {
	t.Helper()
	raw, err := canonjson.Decode([]byte(orgFactDoc), 0)
	if err != nil {
		t.Fatal(err)
	}
	revID := ids.New()
	full := resources.Render(raw.(map[string]any), resources.Managed{ID: resID, RevisionID: revID, RevisionSequence: 1, CreatedAt: orgStamp, UpdatedAt: orgStamp})
	b, err := canonjson.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	path := "resources/" + resID + "/resource.json"
	bf := packages.BytesFile(path, packages.RoleResource, b)
	m, d, err := packages.BuildManifest(packages.PackageInfo{ID: ids.New(), Name: "Org package", Version: "1.0.0", CreatedAt: orgStamp,
		Publisher: packages.Publisher{ID: "org.publisher", Name: "Org Publisher"}, MinimumCoreVersion: "1.0.0", RequiredFeatures: []string{}},
		[]packages.ResourceEntry{{ResourceID: resID, RevisionID: revID, Path: path, SHA256: bf.SHA256}},
		[]packages.BuildFile{bf})
	if err != nil {
		t.Fatal(err)
	}
	var sig []byte
	if sign {
		if sig, err = (&packages.Signer{KeyID: keyID, PublisherID: "org.publisher", PublisherName: "Org Publisher", Key: priv}).Sign(m, d); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := packages.WriteArchive(&buf, m, sig, []packages.BuildFile{bf}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// orgBundleDoc is a minimal valid policy bundle document that introduces the
// organization's package publisher key and lists the packages it carries.
func orgBundleDoc(tenant, signingKeyID string, seq, prev int64, packages []any, trustUpdates []any) map[string]any {
	return map[string]any{
		"format": policy.Format, "format_version": policy.FormatVersion, "policy_bundle_id": ids.New(), "tenant_id": tenant,
		"sequence": seq, "previous_sequence": prev, "issued_at": "2020-06-01T00:00:00.000Z", "not_before": "2020-06-01T00:00:00.000Z",
		"expires_at": nil, "minimum_core_version": "1.0.0", "signing_key_id": signingKeyID,
		"scope": map[string]any{"machine_ids": []any{}, "team_ids": []any{}, "employee_ids": []any{}},
		"policy": map[string]any{"mandatory_resources": []any{}, "resource_restrictions": []any{}, "storage_restrictions": []any{}, "client_restrictions": []any{},
			"enforcement_settings": map[string]any{}, "acknowledgment_requirements": []any{},
			"freshness": map[string]any{"maximum_offline_duration_seconds": 3600, "behavior_after_expiration": "require_reconnection"}},
		"resource_payloads": []any{}, "resource_packages": packages, "trust_updates": trustUpdates,
		"integrity": map[string]any{"algorithm": "sha256"},
	}
}

// TestOrgPackageInstallCycle drives the full organization package flow (R-25):
// a bundle introduces the package publisher key and lists the package; the
// sync cycle fetches it, verifies it, installs it as organization content with
// its original identifier, and a second cycle does not reinstall it.
func TestOrgPackageInstallCycle(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	policyPub, policyPriv, _ := ed25519.GenerateKey(rand.Reader)
	pkgPub, pkgPriv, _ := ed25519.GenerateKey(rand.Reader)
	tenant, resID := ids.New(), ids.New()
	archive := buildOrgPackage(t, "pkg-key-1", pkgPriv, resID, true)
	sum := sha256.Sum256(archive)
	pkgSHA := hex.EncodeToString(sum[:])

	doc := orgBundleDoc(tenant, "org-key-1", 1, 0,
		[]any{map[string]any{"sha256": pkgSHA, "size": int64(len(archive))}},
		[]any{map[string]any{"action": "add", "key_id": "pkg-key-1", "role": "package",
			"public_key": base64.StdEncoding.EncodeToString(pkgPub), "valid_from": "2020-01-01T00:00:00.000Z", "valid_until": nil}})
	bundleRaw, bundleSig, err := policy.Issue(policyPriv, doc)
	if err != nil {
		t.Fatal(err)
	}
	bundleID := doc["policy_bundle_id"].(string)

	var pkgHits int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sync/v1/enroll":
			_ = json.NewEncoder(w).Encode(map[string]any{"tenant_id": tenant, "credential": "cred-1", "subscription_state": "active"})
		case "/sync/v1/policy/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{"sequence": 1, "policy_bundle_id": bundleID, "subscription_state": "active"})
		case "/sync/v1/policy/" + bundleID:
			_ = json.NewEncoder(w).Encode(map[string]any{"bundle": json.RawMessage(bundleRaw), "signature": bundleSig})
		case "/sync/v1/packages/" + pkgSHA:
			atomic.AddInt64(&pkgHits, 1)
			_, _ = w.Write(archive)
		case "/sync/v1/audit/batch":
			var b orgsync.AuditBatch
			_ = json.NewDecoder(r.Body).Decode(&b)
			_ = json.NewEncoder(w).Encode(map[string]any{"batch_id": b.BatchID, "highest_contiguous_sequence": b.LastSequence, "durably_stored": true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"subscription_state": "active"})
		}
	}))
	defer srv.Close()

	inv := &orgsync.Invite{InvitationID: ids.New(), TenantID: tenant, SyncURL: srv.URL, Token: "t", ExpiresAt: "2099-01-01T00:00:00.000Z",
		PolicyKeys: []orgsync.PolicyKey{{KeyID: "org-key-1", PublicKey: base64.StdEncoding.EncodeToString(policyPub), ValidFrom: "2020-01-01T00:00:00.000Z"}}}
	value, _ := orgsync.EncodeInvite(inv)
	if err := inst.Enroll(ctx, value, "1.2.0", srv.Client()); err != nil {
		t.Fatal(err)
	}
	s, err := inst.Syncer(ctx, "1.2.0", srv.Client())
	if err != nil || s == nil {
		t.Fatalf("syncer: %v %v", s, err)
	}
	res, err := s.Once(ctx)
	if err != nil {
		t.Fatalf("cycle: %v", err)
	}
	if res.PackageError != "" {
		t.Fatalf("package advisory error: %s", res.PackageError)
	}
	if pkgHits != 1 {
		t.Fatalf("package fetched %d times", pkgHits)
	}
	// The publisher key is a package_publisher anchor, bound to the tenant.
	as, _ := inst.DB.Read().TrustAnchorsByKey(ctx, "pkg-key-1")
	if len(as) != 1 || as[0].Kind != "package_publisher" || as[0].Status != "active" || as[0].OrganizationID == nil || *as[0].OrganizationID != tenant {
		t.Fatalf("package anchor %+v", as)
	}
	// The resource is installed under its original identifier, in the
	// organization scope, active and organization_trusted.
	r, err := inst.DB.Read().GetResource(ctx, resID)
	if err != nil {
		t.Fatal(err)
	}
	if r == nil {
		t.Fatal("resource not installed")
	}
	if r.Scope != "organization" || r.OrganizationID == nil || *r.OrganizationID != tenant {
		t.Fatalf("resource scope %+v", r)
	}
	if r.LifecycleState != "active" || r.TrustLevel != "organization_trusted" {
		t.Fatalf("resource state %s %s", r.LifecycleState, r.TrustLevel)
	}
	j, err := inst.DB.Read().CommittedImportByPackageHash(ctx, pkgSHA)
	if err != nil || j == nil || j.Status != "committed" {
		t.Fatalf("import job %+v %v", j, err)
	}
	// A second cycle does not fetch or install the same package again.
	res2, err := s.Once(ctx)
	if err != nil {
		t.Fatalf("second cycle: %v", err)
	}
	if res2.PackageError != "" {
		t.Fatalf("second cycle package advisory: %s", res2.PackageError)
	}
	if pkgHits != 1 {
		t.Fatalf("second cycle re-fetched the package: %d hits", pkgHits)
	}
	if j2, _ := inst.DB.Read().CommittedImportByPackageHash(ctx, pkgSHA); j2 == nil || j2.ID != j.ID {
		t.Fatalf("second cycle created another import job: %+v", j2)
	}
}

// TestOrgPackageWithdrawal is R-25 §6, the Standing Rules Database way: when the
// bundle stops listing a package, the resources it installed are archived (kept,
// no longer delivered); resources of packages still listed are untouched; and
// listing the package again reinstates them.
func TestOrgPackageWithdrawal(t *testing.T) {
	ctx := context.Background()
	inst, err := Open(ctx, testConfig(t), OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	policyPub, policyPriv, _ := ed25519.GenerateKey(rand.Reader)
	pkgPub, pkgPriv, _ := ed25519.GenerateKey(rand.Reader)
	tenant, resA, resB := ids.New(), ids.New(), ids.New()
	archives := map[string][]byte{}
	ref := func(resID string) map[string]any {
		a := buildOrgPackage(t, "pkg-key-1", pkgPriv, resID, true)
		s := sha256.Sum256(a)
		sha := hex.EncodeToString(s[:])
		archives[sha] = a
		return map[string]any{"sha256": sha, "size": int64(len(a))}
	}
	refA, refB := ref(resA), ref(resB)
	type issued struct {
		id  string
		raw []byte
		sig string
	}
	key := []any{map[string]any{"action": "add", "key_id": "pkg-key-1", "role": "package",
		"public_key": base64.StdEncoding.EncodeToString(pkgPub), "valid_from": "2020-01-01T00:00:00.000Z", "valid_until": nil}}
	issue := func(seq int64, pkgs []any, tu []any) issued {
		d := orgBundleDoc(tenant, "org-key-1", seq, seq-1, pkgs, tu)
		raw, sig, err := policy.Issue(policyPriv, d)
		if err != nil {
			t.Fatal(err)
		}
		return issued{d["policy_bundle_id"].(string), raw, sig}
	}
	bundles := map[int64]issued{
		1: issue(1, []any{refA, refB}, key),
		2: issue(2, []any{refB}, nil),
		3: issue(3, []any{refA, refB}, nil),
	}
	var cur int64 = 1
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/sync/v1/enroll":
			_ = json.NewEncoder(w).Encode(map[string]any{"tenant_id": tenant, "credential": "cred-1", "subscription_state": "active"})
		case p == "/sync/v1/policy/latest":
			b := bundles[atomic.LoadInt64(&cur)]
			_ = json.NewEncoder(w).Encode(map[string]any{"sequence": atomic.LoadInt64(&cur), "policy_bundle_id": b.id, "subscription_state": "active"})
		case strings.HasPrefix(p, "/sync/v1/policy/"):
			for _, b := range bundles {
				if p == "/sync/v1/policy/"+b.id {
					_ = json.NewEncoder(w).Encode(map[string]any{"bundle": json.RawMessage(b.raw), "signature": b.sig})
				}
			}
		case strings.HasPrefix(p, "/sync/v1/packages/"):
			_, _ = w.Write(archives[strings.TrimPrefix(p, "/sync/v1/packages/")])
		case p == "/sync/v1/audit/batch":
			var b orgsync.AuditBatch
			_ = json.NewDecoder(r.Body).Decode(&b)
			_ = json.NewEncoder(w).Encode(map[string]any{"batch_id": b.BatchID, "highest_contiguous_sequence": b.LastSequence, "durably_stored": true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"subscription_state": "active"})
		}
	}))
	defer srv.Close()
	inv := &orgsync.Invite{InvitationID: ids.New(), TenantID: tenant, SyncURL: srv.URL, Token: "t", ExpiresAt: "2099-01-01T00:00:00.000Z",
		PolicyKeys: []orgsync.PolicyKey{{KeyID: "org-key-1", PublicKey: base64.StdEncoding.EncodeToString(policyPub), ValidFrom: "2020-01-01T00:00:00.000Z"}}}
	value, _ := orgsync.EncodeInvite(inv)
	if err := inst.Enroll(ctx, value, "1.2.0", srv.Client()); err != nil {
		t.Fatal(err)
	}
	s, err := inst.Syncer(ctx, "1.2.0", srv.Client())
	if err != nil || s == nil {
		t.Fatalf("syncer: %v %v", s, err)
	}
	state := func(id string) string {
		t.Helper()
		r, err := inst.DB.Read().GetResource(ctx, id)
		if err != nil || r == nil {
			t.Fatalf("resource %s: %v", id, err)
		}
		return r.LifecycleState
	}
	cycle := func(seq int64) {
		t.Helper()
		atomic.StoreInt64(&cur, seq)
		res, err := s.Once(ctx)
		if err != nil || res.PackageError != "" {
			t.Fatalf("cycle %d: %v %q", seq, err, res.PackageError)
		}
	}
	cycle(1)
	if state(resA) != "active" || state(resB) != "active" {
		t.Fatalf("install: %s %s", state(resA), state(resB))
	}
	cycle(2) // A leaves the bundle
	if state(resA) != "archived" || state(resB) != "active" {
		t.Fatalf("withdrawal: A=%s B=%s", state(resA), state(resB))
	}
	rA, _ := inst.DB.Read().GetResource(ctx, resA)
	if rA.CurrentRevisionID == nil {
		t.Fatal("history lost: no current revision")
	}
	evs, _ := inst.DB.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 50, EventTypes: []string{resources.EventStateChanged}, TargetID: &resA})
	if len(evs) == 0 || evs[len(evs)-1].Details["to_state"] != "archived" {
		t.Fatalf("withdrawal not audited: %+v", evs)
	}
	cycle(2) // idempotent
	if state(resA) != "archived" {
		t.Fatal("second cycle changed the withdrawn resource")
	}
	cycle(3) // A is listed again
	if state(resA) != "active" || state(resB) != "active" {
		t.Fatalf("reinstatement: A=%s B=%s", state(resA), state(resB))
	}
}

// TestOrgPackageInstallRefusals proves the R-25 guarantees: a package whose
// bytes do not match the declared digest is never installed, and neither is a
// package that carries no trusted signature. Both are advisory: the cycle
// completes (policy, audit and heartbeat keep flowing) and the installation
// keeps no trace of the refused package.
func TestOrgPackageInstallRefusals(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	policyPub, policyPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, pkgPriv, _ := ed25519.GenerateKey(rand.Reader)
	tenant := ids.New()
	resA, resB := ids.New(), ids.New()
	archiveA := buildOrgPackage(t, "pkg-key-1", pkgPriv, resA, true)  // served corrupt
	archiveB := buildOrgPackage(t, "pkg-key-1", pkgPriv, resB, false) // unsigned
	sumA := sha256.Sum256(archiveA)
	shaA := hex.EncodeToString(sumA[:])
	sumB := sha256.Sum256(archiveB)
	shaB := hex.EncodeToString(sumB[:])

	doc1 := orgBundleDoc(tenant, "org-key-1", 1, 0,
		[]any{map[string]any{"sha256": shaA, "size": int64(len(archiveA))}},
		[]any{map[string]any{"action": "add", "key_id": "pkg-key-1", "role": "package",
			"public_key": base64.StdEncoding.EncodeToString(pkgPriv.Public().(ed25519.PublicKey)), "valid_from": "2020-01-01T00:00:00.000Z", "valid_until": nil}})
	raw1, sig1, err := policy.Issue(policyPriv, doc1)
	if err != nil {
		t.Fatal(err)
	}
	id1 := doc1["policy_bundle_id"].(string)
	doc2 := orgBundleDoc(tenant, "org-key-1", 2, 1,
		[]any{map[string]any{"sha256": shaB, "size": int64(len(archiveB))}}, nil)
	raw2, sig2, err := policy.Issue(policyPriv, doc2)
	if err != nil {
		t.Fatal(err)
	}
	id2 := doc2["policy_bundle_id"].(string)

	var cycles int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sync/v1/enroll":
			_ = json.NewEncoder(w).Encode(map[string]any{"tenant_id": tenant, "credential": "cred-1", "subscription_state": "active"})
		case "/sync/v1/policy/latest":
			if atomic.AddInt64(&cycles, 1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"sequence": 1, "policy_bundle_id": id1, "subscription_state": "active"})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"sequence": 2, "policy_bundle_id": id2, "subscription_state": "active"})
			}
		case "/sync/v1/policy/" + id1:
			_ = json.NewEncoder(w).Encode(map[string]any{"bundle": json.RawMessage(raw1), "signature": sig1})
		case "/sync/v1/policy/" + id2:
			_ = json.NewEncoder(w).Encode(map[string]any{"bundle": json.RawMessage(raw2), "signature": sig2})
		case "/sync/v1/packages/" + shaA:
			// Corrupt: the same length, but the last byte differs, so the
			// digest cannot match.
			bad := append([]byte(nil), archiveA...)
			bad[len(bad)-1] ^= 0xff
			_, _ = w.Write(bad)
		case "/sync/v1/packages/" + shaB:
			_, _ = w.Write(archiveB)
		case "/sync/v1/audit/batch":
			var b orgsync.AuditBatch
			_ = json.NewDecoder(r.Body).Decode(&b)
			_ = json.NewEncoder(w).Encode(map[string]any{"batch_id": b.BatchID, "highest_contiguous_sequence": b.LastSequence, "durably_stored": true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"subscription_state": "active"})
		}
	}))
	defer srv.Close()

	inv := &orgsync.Invite{InvitationID: ids.New(), TenantID: tenant, SyncURL: srv.URL, Token: "t", ExpiresAt: "2099-01-01T00:00:00.000Z",
		PolicyKeys: []orgsync.PolicyKey{{KeyID: "org-key-1", PublicKey: base64.StdEncoding.EncodeToString(policyPub), ValidFrom: "2020-01-01T00:00:00.000Z"}}}
	value, _ := orgsync.EncodeInvite(inv)
	if err := inst.Enroll(ctx, value, "1.2.0", srv.Client()); err != nil {
		t.Fatal(err)
	}
	s, err := inst.Syncer(ctx, "1.2.0", srv.Client())
	if err != nil || s == nil {
		t.Fatalf("syncer: %v %v", s, err)
	}
	// Cycle 1: the bundle lists package A, but the vault serves corrupt bytes
	// for it. The fetcher must reject them before anything is installed, and
	// the cycle must still complete.
	res1, err := s.Once(ctx)
	if err != nil {
		t.Fatalf("cycle 1: %v", err)
	}
	if res1.PackageError != string(errs.PackageInvalid) {
		t.Fatalf("cycle 1 package advisory: %q", res1.PackageError)
	}
	if ra, _ := inst.DB.Read().GetResource(ctx, resA); ra != nil {
		t.Fatal("corrupt package was installed")
	}
	if j, _ := inst.DB.Read().CommittedImportByPackageHash(ctx, shaA); j != nil {
		t.Fatal("corrupt package left an import job")
	}
	// Cycle 2: package B is valid content but carries no signature, so the
	// trusted requirement refuses it the same way.
	res2, err := s.Once(ctx)
	if err != nil {
		t.Fatalf("cycle 2: %v", err)
	}
	if res2.PackageError != string(errs.PackageUntrusted) {
		t.Fatalf("cycle 2 package advisory: %q", res2.PackageError)
	}
	if rb, _ := inst.DB.Read().GetResource(ctx, resB); rb != nil {
		t.Fatal("untrusted package was installed")
	}
	if j, _ := inst.DB.Read().CommittedImportByPackageHash(ctx, shaB); j != nil {
		t.Fatal("untrusted package left an import job")
	}
}

// TestOrgPackageFetchFailureAndRetry proves the R-25 failure recovery: a vault
// that cannot be reached yields an advisory error and a completed cycle, with
// nothing installed and no partial state; the next cycle retries the fetch —
// dedupe only skips committed packages — and installs the package once the
// vault recovers. The failure is confined to the package: the policy bundle
// of the same cycle (including its trust key) still activates.
func TestOrgPackageFetchFailureAndRetry(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	inst, err := Open(ctx, cfg, OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	policyPub, policyPriv, _ := ed25519.GenerateKey(rand.Reader)
	pkgPub, pkgPriv, _ := ed25519.GenerateKey(rand.Reader)
	tenant, resID := ids.New(), ids.New()
	archive := buildOrgPackage(t, "pkg-key-1", pkgPriv, resID, true)
	sum := sha256.Sum256(archive)
	pkgSHA := hex.EncodeToString(sum[:])

	doc := orgBundleDoc(tenant, "org-key-1", 1, 0,
		[]any{map[string]any{"sha256": pkgSHA, "size": int64(len(archive))}},
		[]any{map[string]any{"action": "add", "key_id": "pkg-key-1", "role": "package",
			"public_key": base64.StdEncoding.EncodeToString(pkgPub), "valid_from": "2020-01-01T00:00:00.000Z", "valid_until": nil}})
	bundleRaw, bundleSig, err := policy.Issue(policyPriv, doc)
	if err != nil {
		t.Fatal(err)
	}
	bundleID := doc["policy_bundle_id"].(string)

	var vaultUp atomic.Bool // false: the vault refuses package downloads
	var pkgHits int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sync/v1/enroll":
			_ = json.NewEncoder(w).Encode(map[string]any{"tenant_id": tenant, "credential": "cred-1", "subscription_state": "active"})
		case "/sync/v1/policy/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{"sequence": 1, "policy_bundle_id": bundleID, "subscription_state": "active"})
		case "/sync/v1/policy/" + bundleID:
			_ = json.NewEncoder(w).Encode(map[string]any{"bundle": json.RawMessage(bundleRaw), "signature": bundleSig})
		case "/sync/v1/packages/" + pkgSHA:
			atomic.AddInt64(&pkgHits, 1)
			if !vaultUp.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": "SYNC_INTERNAL_ERROR"})
				return
			}
			_, _ = w.Write(archive)
		case "/sync/v1/audit/batch":
			var b orgsync.AuditBatch
			_ = json.NewDecoder(r.Body).Decode(&b)
			_ = json.NewEncoder(w).Encode(map[string]any{"batch_id": b.BatchID, "highest_contiguous_sequence": b.LastSequence, "durably_stored": true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"subscription_state": "active"})
		}
	}))
	defer srv.Close()

	inv := &orgsync.Invite{InvitationID: ids.New(), TenantID: tenant, SyncURL: srv.URL, Token: "t", ExpiresAt: "2099-01-01T00:00:00.000Z",
		PolicyKeys: []orgsync.PolicyKey{{KeyID: "org-key-1", PublicKey: base64.StdEncoding.EncodeToString(policyPub), ValidFrom: "2020-01-01T00:00:00.000Z"}}}
	value, _ := orgsync.EncodeInvite(inv)
	if err := inst.Enroll(ctx, value, "1.2.0", srv.Client()); err != nil {
		t.Fatal(err)
	}
	s, err := inst.Syncer(ctx, "1.2.0", srv.Client())
	if err != nil || s == nil {
		t.Fatalf("syncer: %v %v", s, err)
	}
	// Cycle 1: the bundle activates, but the vault refuses the package.
	res1, err := s.Once(ctx)
	if err != nil {
		t.Fatalf("cycle 1: %v", err)
	}
	if res1.PackageError != string(errs.SyncUnavailable) {
		t.Fatalf("cycle 1 package advisory: %q", res1.PackageError)
	}
	if pkgHits != 1 {
		t.Fatalf("package fetched %d times", pkgHits)
	}
	if r, _ := inst.DB.Read().GetResource(ctx, resID); r != nil {
		t.Fatal("resource installed despite the failed fetch")
	}
	if j, _ := inst.DB.Read().CommittedImportByPackageHash(ctx, pkgSHA); j != nil {
		t.Fatal("failed fetch left a committed import job")
	}
	// The failure is confined to the package: the bundle's trust key is in.
	as, _ := inst.DB.Read().TrustAnchorsByKey(ctx, "pkg-key-1")
	if len(as) != 1 || as[0].Kind != "package_publisher" {
		t.Fatalf("package anchor %+v", as)
	}
	// Cycle 2: the vault recovers; the same active bundle is retried and the
	// package installs.
	vaultUp.Store(true)
	res2, err := s.Once(ctx)
	if err != nil {
		t.Fatalf("cycle 2: %v", err)
	}
	if res2.PackageError != "" {
		t.Fatalf("cycle 2 package advisory: %s", res2.PackageError)
	}
	if pkgHits != 2 {
		t.Fatalf("package retried %d times", pkgHits)
	}
	if r, _ := inst.DB.Read().GetResource(ctx, resID); r == nil || r.LifecycleState != "active" {
		t.Fatal("resource not installed after the vault recovered")
	}
}

// TestOrgLockdown is the Core half of the kill switch (R-27 item 3): a signed
// bundle that engages it freezes every local resource write, even the owner's,
// and evaluation delivers only the lockdown rule. A later bundle lifts it.
func TestOrgLockdown(t *testing.T) {
	ctx := context.Background()
	inst, err := Open(ctx, testConfig(t), OpenOptions{Init: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	policyPub, policyPriv, _ := ed25519.GenerateKey(rand.Reader)
	tenant := ids.New()
	issue := func(seq int64, lock any) (string, []byte, string) {
		d := orgBundleDoc(tenant, "org-key-1", seq, seq-1, []any{}, nil)
		if lock != nil {
			d["policy"].(map[string]any)["lockdown"] = lock
		}
		raw, sig, err := policy.Issue(policyPriv, d)
		if err != nil {
			t.Fatal(err)
		}
		return d["policy_bundle_id"].(string), raw, sig
	}
	type bundle struct {
		id, sig string
		raw     []byte
	}
	mk := func(seq int64, lock any) bundle { id, raw, sig := issue(seq, lock); return bundle{id, sig, raw} }
	bundles := map[int64]bundle{1: mk(1, nil),
		2: mk(2, map[string]any{"active": true, "rule_text": "STOP: security incident.", "reason": "breach"}),
		3: mk(3, map[string]any{"active": false, "rule_text": "", "reason": ""})}
	var cur int64 = 1
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/sync/v1/enroll":
			_ = json.NewEncoder(w).Encode(map[string]any{"tenant_id": tenant, "credential": "cred-1", "subscription_state": "active"})
		case p == "/sync/v1/policy/latest":
			b := bundles[atomic.LoadInt64(&cur)]
			_ = json.NewEncoder(w).Encode(map[string]any{"sequence": atomic.LoadInt64(&cur), "policy_bundle_id": b.id, "subscription_state": "active"})
		case strings.HasPrefix(p, "/sync/v1/policy/"):
			for _, b := range bundles {
				if p == "/sync/v1/policy/"+b.id {
					_ = json.NewEncoder(w).Encode(map[string]any{"bundle": json.RawMessage(b.raw), "signature": b.sig})
				}
			}
		case p == "/sync/v1/audit/batch":
			var b orgsync.AuditBatch
			_ = json.NewDecoder(r.Body).Decode(&b)
			_ = json.NewEncoder(w).Encode(map[string]any{"batch_id": b.BatchID, "highest_contiguous_sequence": b.LastSequence, "durably_stored": true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"subscription_state": "active"})
		}
	}))
	defer srv.Close()
	inv := &orgsync.Invite{InvitationID: ids.New(), TenantID: tenant, SyncURL: srv.URL, Token: "t", ExpiresAt: "2099-01-01T00:00:00.000Z",
		PolicyKeys: []orgsync.PolicyKey{{KeyID: "org-key-1", PublicKey: base64.StdEncoding.EncodeToString(policyPub), ValidFrom: "2020-01-01T00:00:00.000Z"}}}
	value, _ := orgsync.EncodeInvite(inv)
	if err := inst.Enroll(ctx, value, "1.2.0", srv.Client()); err != nil {
		t.Fatal(err)
	}
	s, err := inst.Syncer(ctx, "1.2.0", srv.Client())
	if err != nil || s == nil {
		t.Fatalf("syncer: %v %v", s, err)
	}
	write := func() authorization.Decision {
		return inst.Authz.Authorize(ctx, inst.DB.Read(), inst.OwnerSubject(), authorization.Request{Permission: "resource.create",
			Scope: authorization.Scope{Type: authorization.ScopeUser, ID: inst.Identity.OwnerPrincipalID}})
	}
	read := func() authorization.Decision {
		return inst.Authz.Authorize(ctx, inst.DB.Read(), inst.OwnerSubject(), authorization.Request{Permission: "resource.list",
			Scope: authorization.Scope{Type: authorization.ScopeUser, ID: inst.Identity.OwnerPrincipalID}})
	}
	text := func() string {
		x, err := policy.Source{}.Lockdown(ctx, inst.DB.Read())
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	cycle := func(seq int64) {
		t.Helper()
		atomic.StoreInt64(&cur, seq)
		if _, err := s.Once(ctx); err != nil {
			t.Fatalf("cycle %d: %v", seq, err)
		}
	}
	cycle(1)
	if text() != "" || !write().Allowed() {
		t.Fatalf("no lockdown yet: %q %+v", text(), write())
	}
	cycle(2)
	if text() != "STOP: security incident." || write().Allowed() || !read().Allowed() {
		t.Fatalf("lockdown: text=%q write=%+v read=%+v", text(), write(), read())
	}
	cycle(3)
	if text() != "" || !write().Allowed() {
		t.Fatalf("lifted: %q %+v", text(), write())
	}
}
