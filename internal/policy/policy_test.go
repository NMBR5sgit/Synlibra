package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/evaluation"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

var ctx = context.Background()

type env struct {
	t       *testing.T
	db      *storage.DB
	clk     *clock.Fake
	m       *Manager
	tenant  string
	machine string
	priv    ed25519.PrivateKey
	anchor  string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	db, err := storage.Open(ctx, filepath.Join(t.TempDir(), "core.db"), storage.Options{Create: true, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	e := &env{t: t, db: db, clk: clk, tenant: ids.New(), machine: ids.New(), priv: priv, anchor: ids.New()}
	e.tx(func(tx *storage.Tx) error {
		if err := tx.InsertMachine(ctx, &storage.Machine{ID: e.machine, Fingerprint: ids.New(), Status: "active"}); err != nil {
			return err
		}
		org := e.tenant
		if err := tx.InsertTrustAnchor(ctx, &storage.TrustAnchor{ID: e.anchor, OrganizationID: &org, Kind: "organization_policy", KeyID: "org-key-1", Algorithm: "Ed25519",
			PublicKey: pub, Status: "active", ValidFrom: "2026-01-01T00:00:00.000Z"}); err != nil {
			return err
		}
		return tx.PutPolicyState(ctx, &storage.PolicyState{OrganizationID: &org})
	})
	e.m = &Manager{DB: db, MachineID: e.machine, CoreVersion: "1.2.0"}
	return e
}

func (e *env) tx(fn func(tx *storage.Tx) error) {
	e.t.Helper()
	if err := e.db.WithTx(ctx, fn); err != nil {
		e.t.Fatal(err)
	}
}

// doc builds a valid bundle document for sequence seq.
func (e *env) doc(seq, prev int64) map[string]any {
	return map[string]any{
		"format": Format, "format_version": FormatVersion, "policy_bundle_id": ids.New(), "tenant_id": e.tenant,
		"sequence": seq, "previous_sequence": prev, "issued_at": "2026-12-18T11:00:00.000Z", "not_before": "2026-12-18T11:00:00.000Z",
		"expires_at": nil, "minimum_core_version": "1.0.0", "signing_key_id": "org-key-1",
		"scope": map[string]any{"machine_ids": []any{}, "team_ids": []any{}, "employee_ids": []any{}},
		"policy": map[string]any{
			"mandatory_resources": []any{}, "resource_restrictions": []any{}, "storage_restrictions": []any{}, "client_restrictions": []any{},
			"enforcement_settings": map[string]any{},
			"acknowledgment_requirements": []any{
				map[string]any{"requirement_id": "org.ai-use", "title": "AI use policy", "resource_id": nil, "revision_id": nil, "valid_for_seconds": 3600,
					"non_overridable": false, "rescinded": false, "scope": nil},
			},
			"freshness": map[string]any{"maximum_offline_duration_seconds": 604800, "behavior_after_expiration": "require_reconnection"},
		},
		"resource_payloads": []any{},
		"integrity":         map[string]any{"algorithm": "sha256"},
	}
}

func (e *env) issue(doc map[string]any) ([]byte, string) {
	e.t.Helper()
	b, sig, err := Issue(e.priv, doc)
	if err != nil {
		e.t.Fatal(err)
	}
	return b, sig
}

func (e *env) apply(doc map[string]any) (*Outcome, error) {
	b, sig := e.issue(doc)
	return e.m.Apply(ctx, b, sig)
}

func (e *env) state() *storage.PolicyState {
	st, err := e.db.Read().GetPolicyState(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func wantReject(t *testing.T, err error, code errs.Code, reason Reason) {
	t.Helper()
	if errs.CodeOf(err) != code || ReasonOf(err) != reason {
		t.Fatalf("want %s/%s, got %v (%s/%s)", code, reason, err, errs.CodeOf(err), ReasonOf(err))
	}
}

func TestActivation(t *testing.T) {
	e := newEnv(t)
	d := e.doc(1, 0)
	out, err := e.apply(d)
	if err != nil || out.Sequence != 1 || out.PolicyGeneration != 1 || out.Idempotent {
		t.Fatalf("activate: %+v %v", out, err)
	}
	st := e.state()
	if st.ActiveSequence != 1 || st.ActiveBundleID == nil || *st.ActiveBundleID != d["policy_bundle_id"] || st.PolicyGeneration != 1 ||
		st.FreshnessDeadline == nil || *st.FreshnessDeadline != "2026-12-25T12:00:00.000Z" {
		t.Fatalf("state %+v", st)
	}
	m, _ := e.db.Read().GetMachine(ctx, e.machine)
	if m.LastPolicySequence != 1 || m.LastVerifiedAt == nil {
		t.Fatalf("machine %+v", m)
	}
	evs, _ := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 10, EventTypes: []string{EventActivated}})
	if len(evs) != 1 {
		t.Fatalf("activation audit %d", len(evs))
	}
	// A newer bundle supersedes the old one and advances the generation.
	if out, err = e.apply(e.doc(2, 1)); err != nil || out.PolicyGeneration != 2 {
		t.Fatalf("second: %+v %v", out, err)
	}
	old, _ := e.db.Read().GetPolicyBundle(ctx, d["policy_bundle_id"].(string))
	if old.Status != "superseded" {
		t.Fatalf("old bundle %s", old.Status)
	}
}

func TestExactRetransmissionIsIdempotent(t *testing.T) {
	e := newEnv(t)
	b, sig := e.issue(e.doc(1, 0))
	if _, err := e.m.Apply(ctx, b, sig); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(time.Hour)
	before := e.state()
	out, err := e.m.Apply(ctx, b, sig)
	if err != nil || !out.Idempotent || out.PolicyGeneration != before.PolicyGeneration {
		t.Fatalf("retransmission: %+v %v", out, err)
	}
	if after := e.state(); *after.LastVerifiedAt != *before.LastVerifiedAt || after.PolicyGeneration != before.PolicyGeneration {
		t.Fatalf("retransmission changed state: %+v -> %+v", before, after)
	}
}

func TestRejections(t *testing.T) {
	e := newEnv(t)
	if _, err := e.apply(e.doc(1, 0)); err != nil {
		t.Fatal(err)
	}
	active := *e.state().ActiveBundleID
	_, other, _ := ed25519.GenerateKey(rand.Reader)

	mod := func(seq, prev int64, f func(d map[string]any)) map[string]any {
		d := e.doc(seq, prev)
		f(d)
		return d
	}
	pol := func(d map[string]any) map[string]any { return d["policy"].(map[string]any) }
	cases := []struct {
		name   string
		doc    map[string]any
		sign   ed25519.PrivateKey
		code   errs.Code
		reason Reason
	}{
		{"rollback", e.doc(1, 0), nil, errs.PolicyRollbackRejected, ReasonRollback},
		{"same sequence, different bundle", e.doc(1, 0), nil, errs.PolicyRollbackRejected, ReasonRollback},
		{"gap", e.doc(5, 3), nil, errs.PolicyInvalid, ReasonSequenceGap},
		{"wrong tenant", mod(2, 1, func(d map[string]any) { d["tenant_id"] = ids.New() }), nil, errs.PolicyScopeMismatch, ReasonTenantMismatch},
		{"untrusted key", mod(2, 1, func(d map[string]any) { d["signing_key_id"] = "stranger" }), nil, errs.PolicyInvalidSignature, ReasonKeyUntrusted},
		{"signature by another key", e.doc(2, 1), other, errs.PolicyInvalidSignature, ReasonBadSignature},
		{"other machine", mod(2, 1, func(d map[string]any) { d["scope"].(map[string]any)["machine_ids"] = []any{ids.New()} }), nil, errs.PolicyScopeMismatch, ReasonScope},
		{"newer core required", mod(2, 1, func(d map[string]any) { d["minimum_core_version"] = "9.0.0" }), nil, errs.PolicyInvalid, ReasonIncompatible},
		{"not yet effective", mod(2, 1, func(d map[string]any) { d["not_before"] = "2027-01-01T00:00:00.000Z" }), nil, errs.PolicyInvalid, ReasonNotYet},
		{"expired", mod(2, 1, func(d map[string]any) { d["expires_at"] = "2026-12-18T11:30:00.000Z" }), nil, errs.PolicyStale, ReasonExpired},
		{"offline too long", mod(2, 1, func(d map[string]any) {
			pol(d)["freshness"].(map[string]any)["maximum_offline_duration_seconds"] = 100 * 24 * 3600
		}), nil, errs.PolicyInvalid, ReasonInvalidPolicy},
		{"unknown behavior", mod(2, 1, func(d map[string]any) { pol(d)["freshness"].(map[string]any)["behavior_after_expiration"] = "ignore" }), nil, errs.PolicyInvalid, ReasonInvalidPolicy},
		{"duplicate requirement", mod(2, 1, func(d map[string]any) {
			r := pol(d)["acknowledgment_requirements"].([]any)
			pol(d)["acknowledgment_requirements"] = append(r, r[0])
		}), nil, errs.PolicyInvalid, ReasonInvalidPolicy},
		{"bad format", mod(2, 1, func(d map[string]any) { d["format"] = "other" }), nil, errs.PolicyInvalid, ReasonBadFormat},
	}
	for _, c := range cases {
		key := e.priv
		if c.sign != nil {
			key = c.sign
		}
		b, sig, err := Issue(key, c.doc)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.m.Apply(ctx, b, sig)
		t.Run(c.name, func(t *testing.T) { wantReject(t, err, c.code, c.reason) })
	}
	// Nothing above changed the active policy, and every refusal was audited.
	if st := e.state(); st.ActiveSequence != 1 || *st.ActiveBundleID != active || st.PolicyGeneration != 1 {
		t.Fatalf("rejections changed the policy: %+v", st)
	}
	evs, _ := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 100, EventTypes: []string{EventRejected}})
	if len(evs) != len(cases) {
		t.Fatalf("rejection audit %d want %d", len(evs), len(cases))
	}

	// Tampering after signing: the digest no longer matches.
	d := e.doc(2, 1)
	b, sig := e.issue(d)
	tampered := []byte(string(b))
	i := indexOf(string(tampered), "AI use policy")
	copy(tampered[i:], "AI use polizy")
	_, err := e.m.Apply(ctx, tampered, sig)
	wantReject(t, err, errs.PolicyInvalidSignature, ReasonDigestMismatch)
	// A signature moved onto a different sequence does not verify.
	d2 := e.doc(3, 2)
	b2, _ := e.issue(d2)
	_, err = e.m.Apply(ctx, b2, sig)
	wantReject(t, err, errs.PolicyInvalidSignature, ReasonBadSignature)
	// Garbage signature encodings.
	_, err = e.m.Apply(ctx, b, "not base64!")
	wantReject(t, err, errs.PolicyInvalidSignature, ReasonBadSignature)
	_, err = e.m.Apply(ctx, b, base64.StdEncoding.EncodeToString([]byte("short")))
	wantReject(t, err, errs.PolicyInvalidSignature, ReasonBadSignature)

	// A refused bundle never occupies its sequence: the genuine one still activates.
	if out, err := e.m.Apply(ctx, b, sig); err != nil || out.Sequence != 2 {
		t.Fatalf("genuine bundle after forgeries: %+v %v", out, err)
	}
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestSigningKeyStatus(t *testing.T) {
	e := newEnv(t)
	// Retired first: revocation is final and cannot be undone.
	for _, c := range []struct {
		status string
		reason Reason
	}{{"retired", ReasonKeyRetired}, {"revoked", ReasonKeyRevoked}} {
		status, reason := c.status, c.reason
		e.tx(func(tx *storage.Tx) error { return tx.SetTrustAnchorStatus(ctx, e.anchor, status) })
		_, err := e.apply(e.doc(1, 0))
		wantReject(t, err, errs.PolicyInvalidSignature, reason)
		if status == "retired" {
			e.tx(func(tx *storage.Tx) error { return tx.SetTrustAnchorStatus(ctx, e.anchor, "active") })
		}
	}
	// A key that was not yet valid when the bundle was issued.
	e2 := newEnv(t)
	d := e2.doc(1, 0)
	d["issued_at"] = "2025-06-01T00:00:00.000Z"
	d["not_before"] = "2025-06-01T00:00:00.000Z"
	_, err := e2.apply(d)
	wantReject(t, err, errs.PolicyInvalidSignature, ReasonKeyNotValid)
}

func TestNotEnrolledAndOtherTenantAnchor(t *testing.T) {
	e := newEnv(t)
	e.tx(func(tx *storage.Tx) error { return tx.PutPolicyState(ctx, &storage.PolicyState{}) })
	_, err := e.apply(e.doc(1, 0))
	wantReject(t, err, errs.PolicyNotEnrolled, ReasonNotEnrolled)

	// A key trusted for a different organization has no authority here.
	e2 := newEnv(t)
	other := ids.New()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	e2.tx(func(tx *storage.Tx) error {
		return tx.InsertTrustAnchor(ctx, &storage.TrustAnchor{ID: ids.New(), OrganizationID: &other, Kind: "organization_policy", KeyID: "foreign", Algorithm: "Ed25519",
			PublicKey: pub, Status: "active", ValidFrom: "2026-01-01T00:00:00.000Z"})
	})
	d := e2.doc(1, 0)
	d["signing_key_id"] = "foreign"
	b, sig, _ := Issue(priv, d)
	_, err = e2.m.Apply(ctx, b, sig)
	wantReject(t, err, errs.PolicyInvalidSignature, ReasonKeyUntrusted)
}

func TestActivationIsAtomic(t *testing.T) {
	e := newEnv(t)
	if _, err := e.apply(e.doc(1, 0)); err != nil {
		t.Fatal(err)
	}
	before := e.state()
	// A conflicting record for sequence 2 makes the insert inside the
	// activation transaction fail; nothing else may change.
	e.tx(func(tx *storage.Tx) error {
		return tx.InsertPolicyBundle(ctx, &storage.PolicyBundle{ID: ids.New(), OrganizationID: e.tenant, Sequence: 2, SchemaVersion: "1.0", IssuedAt: "2026-12-18T11:00:00.000Z",
			SigningKeyID: "x", ManifestJSON: "{}", Signature: []byte{1}, BundleHash: string(make([]byte, 0)) + "0000000000000000000000000000000000000000000000000000000000000000", Status: "rejected"})
	})
	if _, err := e.apply(e.doc(2, 1)); err == nil {
		t.Fatal("conflicting sequence activated")
	}
	after := e.state()
	if after.ActiveSequence != 1 || *after.ActiveBundleID != *before.ActiveBundleID || after.PolicyGeneration != before.PolicyGeneration {
		t.Fatalf("failed activation changed state: %+v -> %+v", before, after)
	}
	m, _ := e.db.Read().GetMachine(ctx, e.machine)
	if m.LastPolicySequence != 1 {
		t.Fatalf("machine sequence %d", m.LastPolicySequence)
	}
	if b, _ := e.db.Read().ActivePolicyBundle(ctx); b == nil || b.Sequence != 1 || b.Status != "active" {
		t.Fatalf("active bundle %+v", b)
	}
}

func TestRequirementSource(t *testing.T) {
	e := newEnv(t)
	src := Source{}
	human := ids.New()
	ext, ns := "emp-7", "org"
	e.tx(func(tx *storage.Tx) error {
		return tx.InsertPrincipal(ctx, &storage.Principal{ID: human, Type: "local_user", DisplayName: "h", Source: "local", Status: "active", ExternalID: &ext, IDNamespace: &ns})
	})
	sub := authorization.Subject{PrincipalID: human}
	// Enrolled without a verified bundle: unknown, never "none".
	if _, err := src.Requirements(ctx, e.db.Read(), sub, human); errs.CodeOf(err) != errs.PolicyInvalid {
		t.Fatalf("enrolled without bundle: %v", err)
	}
	d := e.doc(1, 0)
	reqs := d["policy"].(map[string]any)["acknowledgment_requirements"].([]any)
	d["policy"].(map[string]any)["acknowledgment_requirements"] = append(reqs,
		map[string]any{"requirement_id": "org.only-emp-9", "title": "Emp 9 only", "resource_id": nil, "revision_id": nil, "valid_for_seconds": 0,
			"non_overridable": true, "rescinded": false, "scope": map[string]any{"machine_ids": []any{}, "team_ids": []any{}, "employee_ids": []any{"emp-9"}}},
		map[string]any{"requirement_id": "org.team", "title": "Team", "resource_id": nil, "revision_id": nil, "valid_for_seconds": 60,
			"non_overridable": false, "rescinded": false, "scope": map[string]any{"machine_ids": []any{}, "team_ids": []any{"t1"}, "employee_ids": []any{}}})
	if _, err := e.apply(d); err != nil {
		t.Fatal(err)
	}
	got, err := src.Requirements(ctx, e.db.Read(), sub, human)
	if err != nil || len(got) != 2 || got[0].ID != "org.ai-use" || got[0].ValidFor != time.Hour || got[1].ID != "org.team" {
		t.Fatalf("requirements %+v %v", got, err)
	}
	// A standalone installation has no requirements at all.
	solo := newEnv(t)
	solo.tx(func(tx *storage.Tx) error { return tx.PutPolicyState(ctx, &storage.PolicyState{}) })
	if got, err := src.Requirements(ctx, solo.db.Read(), sub, human); err != nil || len(got) != 0 {
		t.Fatalf("standalone %+v %v", got, err)
	}
}

func TestConfirmFresh(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.ConfirmFresh(ctx, 1); errs.CodeOf(err) != errs.PolicyStale {
		t.Fatalf("nothing active: %v", err)
	}
	if _, err := e.apply(e.doc(1, 0)); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(48 * time.Hour)
	if _, err := e.m.ConfirmFresh(ctx, 7); errs.CodeOf(err) != errs.PolicyStale {
		t.Fatalf("wrong sequence confirmed: %v", err)
	}
	dl, err := e.m.ConfirmFresh(ctx, 1)
	if err != nil || dl != "2026-12-27T12:00:00.000Z" {
		t.Fatalf("deadline %s %v", dl, err)
	}
	if st := e.state(); *st.FreshnessDeadline != dl || st.PolicyGeneration != 1 || st.ActiveSequence != 1 {
		t.Fatalf("state %+v", st)
	}
}

func TestFreshnessSource(t *testing.T) {
	e := newEnv(t)
	src := Source{}
	if _, err := src.Freshness(ctx, e.db.Read(), e.clk.Now()); errs.CodeOf(err) != errs.PolicyInvalid {
		t.Fatalf("enrolled without bundle: %v", err)
	}
	if _, err := e.apply(e.doc(1, 0)); err != nil {
		t.Fatal(err)
	}
	f, err := src.Freshness(ctx, e.db.Read(), e.clk.Now())
	if err != nil || f.Expired || f.Behavior != "require_reconnection" {
		t.Fatalf("fresh: %+v %v", f, err)
	}
	if f, _ := src.Freshness(ctx, e.db.Read(), e.clk.Now().Add(8*24*time.Hour)); !f.Expired {
		t.Fatal("not expired after the offline duration")
	}
	// A missing deadline cannot establish freshness.
	e.tx(func(tx *storage.Tx) error {
		st, _ := tx.Q.GetPolicyState(ctx)
		st.FreshnessDeadline = nil
		return tx.PutPolicyState(ctx, st)
	})
	if f, _ := src.Freshness(ctx, e.db.Read(), e.clk.Now()); !f.Expired {
		t.Fatal("unknown freshness treated as fresh")
	}
	solo := newEnv(t)
	solo.tx(func(tx *storage.Tx) error { return tx.PutPolicyState(ctx, &storage.PolicyState{}) })
	if f, err := src.Freshness(ctx, solo.db.Read(), solo.clk.Now()); err != nil || f.Expired {
		t.Fatalf("standalone: %+v %v", f, err)
	}
}

func TestResourceSectionsAndOrgPolicy(t *testing.T) {
	e := newEnv(t)
	human, ext, ns := ids.New(), "emp-7", "org"
	e.tx(func(tx *storage.Tx) error {
		return tx.InsertPrincipal(ctx, &storage.Principal{ID: human, Type: "local_user", DisplayName: "h", Source: "local", Status: "active", ExternalID: &ext, IDNamespace: &ns})
	})
	src := Source{}
	if _, err := src.OrgPolicy(ctx, e.db.Read(), human); errs.CodeOf(err) != errs.PolicyInvalid {
		t.Fatalf("enrolled without bundle: %v", err)
	}
	mine, theirs, restricted := ids.New(), ids.New(), ids.New()
	empScope := func(id string) map[string]any {
		return map[string]any{"machine_ids": []any{}, "team_ids": []any{}, "employee_ids": []any{id}}
	}
	d := e.doc(1, 0)
	pol := d["policy"].(map[string]any)
	pol["mandatory_resources"] = []any{
		map[string]any{"resource_id": mine, "revision_id": nil, "scope": nil},
		map[string]any{"resource_id": theirs, "revision_id": nil, "scope": empScope("emp-9")},
	}
	pol["resource_restrictions"] = []any{
		map[string]any{"restriction_id": "r1", "resource_ids": []any{restricted}, "resource_types": []any{}, "authorities": []any{"imported"}, "scope": nil},
		map[string]any{"restriction_id": "r2", "resource_ids": []any{}, "resource_types": []any{"skill"}, "authorities": []any{}, "scope": empScope("emp-9")},
	}
	d["resource_payloads"] = []any{map[string]any{"resource_id": mine, "sha256": strings.Repeat("a", 64), "size": 10}}
	if _, err := e.apply(d); err != nil {
		t.Fatal(err)
	}
	p, err := src.OrgPolicy(ctx, e.db.Read(), human)
	if err != nil || len(p.Mandates) != 1 || p.Mandates[0].ResourceID != mine || len(p.Restrictions) != 1 || p.Restrictions[0].ID != "r1" ||
		p.Restrictions[0].Authorities[0] != "imported" || p.PayloadHashes[mine] != strings.Repeat("a", 64) {
		t.Fatalf("org policy %+v %v", p, err)
	}
	solo := newEnv(t)
	solo.tx(func(tx *storage.Tx) error { return tx.PutPolicyState(ctx, &storage.PolicyState{}) })
	if p, err := src.OrgPolicy(ctx, solo.db.Read(), human); err != nil || p != nil {
		t.Fatalf("standalone %+v %v", p, err)
	}

	// Invalid sections are refused as a whole bundle.
	bad := func(name string, f func(pol map[string]any)) {
		t.Helper()
		d := e.doc(2, 1)
		f(d["policy"].(map[string]any))
		_, err := e.apply(d)
		if ReasonOf(err) != ReasonInvalidPolicy {
			t.Errorf("%s: %v", name, err)
		}
	}
	restr := func(m map[string]any) []any {
		base := map[string]any{"restriction_id": "x", "resource_ids": []any{ids.New()}, "resource_types": []any{}, "authorities": []any{}, "scope": nil}
		for k, v := range m {
			base[k] = v
		}
		return []any{base}
	}
	bad("mandate not uuid", func(p map[string]any) {
		p["mandatory_resources"] = []any{map[string]any{"resource_id": "x", "revision_id": nil, "scope": nil}}
	})
	bad("duplicate mandate", func(p map[string]any) {
		m := map[string]any{"resource_id": mine, "revision_id": nil, "scope": nil}
		p["mandatory_resources"] = []any{m, m}
	})
	bad("restriction targets organization authority", func(p map[string]any) {
		p["resource_restrictions"] = restr(map[string]any{"authorities": []any{"organization_policy"}})
	})
	bad("restriction names nothing", func(p map[string]any) {
		p["resource_restrictions"] = restr(map[string]any{"resource_ids": []any{}})
	})
	bad("restriction of a mandated resource", func(p map[string]any) {
		p["mandatory_resources"] = []any{map[string]any{"resource_id": mine, "revision_id": nil, "scope": nil}}
		p["resource_restrictions"] = restr(map[string]any{"resource_ids": []any{mine}})
	})
	bad("empty restriction id", func(p map[string]any) { p["resource_restrictions"] = restr(map[string]any{"restriction_id": ""}) })
}

// --- key rotation and recovery (§12.6, R-23) ---

type testKey struct {
	id   string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newKey(id string) testKey {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return testKey{id, pub, priv}
}

func (k testKey) add(role string) map[string]any {
	return map[string]any{"action": "add", "key_id": k.id, "role": role, "public_key": base64.StdEncoding.EncodeToString(k.pub),
		"valid_from": "2026-01-01T00:00:00.000Z", "valid_until": nil}
}

func upd(action, id, role string) map[string]any {
	return map[string]any{"action": action, "key_id": id, "role": role, "public_key": "", "valid_from": "", "valid_until": nil}
}

// signed issues doc signed by key k (its key id is written into the bundle).
func (e *env) signed(k testKey, seq, prev int64, updates ...map[string]any) ([]byte, string) {
	e.t.Helper()
	d := e.doc(seq, prev)
	d["signing_key_id"] = k.id
	us := []any{}
	for _, u := range updates {
		us = append(us, u)
	}
	d["trust_updates"] = us
	b, sig, err := Issue(k.priv, d)
	if err != nil {
		e.t.Fatal(err)
	}
	return b, sig
}

func (e *env) applySigned(k testKey, seq, prev int64, updates ...map[string]any) error {
	b, sig := e.signed(k, seq, prev, updates...)
	_, err := e.m.Apply(ctx, b, sig)
	return err
}

func (e *env) anchorStatus(id string) string {
	as, _ := e.db.Read().TrustAnchorsByKey(ctx, id)
	if len(as) != 1 {
		return "absent"
	}
	return as[0].Status
}

func TestKeyRotationWithOverlap(t *testing.T) {
	e := newEnv(t)
	k1 := testKey{"org-key-1", nil, e.priv}
	k2 := newKey("org-key-2")
	// The existing key authorizes its replacement; both work during the overlap.
	if err := e.applySigned(k1, 1, 0, k2.add(RolePolicy)); err != nil {
		t.Fatal(err)
	}
	as, _ := e.db.Read().TrustAnchorsByKey(ctx, "org-key-2")
	if len(as) != 1 || as[0].IntroducedBy == nil || *as[0].IntroducedBy != "org-key-1" || RoleOf(&as[0]) != RolePolicy {
		t.Fatalf("anchor %+v", as)
	}
	if err := e.applySigned(k2, 2, 1); err != nil {
		t.Fatalf("new key during overlap: %v", err)
	}
	if err := e.applySigned(k1, 3, 2); err != nil {
		t.Fatalf("old key during overlap: %v", err)
	}
	// Retiring the old key ends the overlap.
	if err := e.applySigned(k2, 4, 3, upd("retire", "org-key-1", RolePolicy)); err != nil {
		t.Fatal(err)
	}
	if s := e.anchorStatus("org-key-1"); s != "retired" {
		t.Fatalf("old key %s", s)
	}
	wantReject(t, e.applySigned(k1, 5, 4), errs.PolicyInvalidSignature, ReasonKeyRetired)
	if err := e.applySigned(k2, 5, 4); err != nil {
		t.Fatal(err)
	}
	// A key the active bundle's authority never authorized does nothing, even
	// if its signature is valid.
	stranger := newKey("never-added")
	wantReject(t, e.applySigned(stranger, 6, 5), errs.PolicyInvalidSignature, ReasonKeyUntrusted)
}

func TestTrustUpdateRules(t *testing.T) {
	e := newEnv(t)
	k1 := testKey{"org-key-1", nil, e.priv}
	k2 := newKey("org-key-2")
	rec := newKey("rec-1")
	if err := e.applySigned(k1, 1, 0, k2.add(RolePolicy)); err != nil {
		t.Fatal(err)
	}
	seq, prev := int64(2), int64(1)
	try := func(name string, reason Reason, signer testKey, updates ...map[string]any) {
		t.Helper()
		err := e.applySigned(signer, seq, prev, updates...)
		if reason == "" {
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			seq, prev = seq+1, seq
			return
		}
		if ReasonOf(err) != reason {
			t.Errorf("%s: %v (%s)", name, err, ReasonOf(err))
		}
	}
	try("key id reuse", ReasonTrustUpdate, k1, k2.add(RolePolicy))
	try("revoke unknown", ReasonTrustUpdate, k1, upd("revoke", "ghost", RolePolicy))
	try("wrong role", ReasonTrustUpdate, k1, upd("revoke", "org-key-2", RoleRecovery))
	try("bad action", ReasonTrustUpdate, k1, upd("promote", "org-key-2", RolePolicy))
	try("duplicate in one bundle", ReasonTrustUpdate, k1, upd("retire", "org-key-2", RolePolicy), upd("revoke", "org-key-2", RolePolicy))
	try("primary adds recovery", ReasonTrustUpdate, k1, rec.add(RoleRecovery))
	try("bad public key", ReasonTrustUpdate, k1, map[string]any{"action": "add", "key_id": "x", "role": RolePolicy, "public_key": "AAAA", "valid_from": "2026-01-01T00:00:00.000Z", "valid_until": nil})
	try("bad valid_from", ReasonTrustUpdate, k1, map[string]any{"action": "add", "key_id": "x", "role": RolePolicy,
		"public_key": base64.StdEncoding.EncodeToString(rec.pub), "valid_from": "soon", "valid_until": nil})
	try("empty key id", ReasonTrustUpdate, k1, upd("revoke", "", RolePolicy))
	// Locking the organization out is refused: both keys gone.
	try("revoke every key", ReasonTrustUpdate, k1, upd("revoke", "org-key-1", RolePolicy), upd("revoke", "org-key-2", RolePolicy))
	// Revoking the signing key itself is fine when another usable key remains.
	try("revoke self with another key left", "", k1, upd("revoke", "org-key-1", RolePolicy))
	if s := e.anchorStatus("org-key-1"); s != "revoked" {
		t.Fatalf("key 1 %s", s)
	}
	// The last remaining key cannot be removed or retired.
	try("retire the last key", ReasonTrustUpdate, k2, upd("retire", "org-key-2", RolePolicy))
	// A revoked key cannot be revoked or retired again, and cannot be re-added.
	try("revoke twice", ReasonTrustUpdate, k2, upd("revoke", "org-key-1", RolePolicy))
	k3 := newKey("org-key-3")
	try("replace in the same bundle", "", k2, k3.add(RolePolicy), upd("retire", "org-key-2", RolePolicy))
	// Rejected updates left the earlier state untouched.
	if s := e.anchorStatus("org-key-3"); s != "active" || e.anchorStatus("org-key-2") != "retired" || e.state().ActiveSequence != seq-1 {
		t.Fatalf("state after rotation: k3=%s k2=%s seq=%d", s, e.anchorStatus("org-key-2"), e.state().ActiveSequence)
	}
}

func TestRecoveryKeyChangesTrustNeverPolicy(t *testing.T) {
	e := newEnv(t)
	k1 := testKey{"org-key-1", nil, e.priv}
	rec := newKey("rec-1")
	pub := rec.pub
	org := e.tenant
	r := RoleRecovery
	e.tx(func(tx *storage.Tx) error {
		return tx.InsertTrustAnchor(ctx, &storage.TrustAnchor{ID: ids.New(), OrganizationID: &org, Kind: "organization_policy", KeyID: rec.id, Algorithm: "Ed25519",
			PublicKey: pub, PublisherID: &r, Status: "active", ValidFrom: "2026-01-01T00:00:00.000Z"})
	})
	k3 := newKey("org-key-3")
	// No policy has ever been activated: a recovery key cannot bootstrap one.
	wantReject(t, e.applySigned(rec, 1, 0, k3.add(RolePolicy)), errs.PolicyInvalid, ReasonRecoveryScope)
	if err := e.applySigned(k1, 1, 0); err != nil {
		t.Fatal(err)
	}
	// A recovery key signing an ordinary bundle is refused.
	wantReject(t, e.applySigned(rec, 2, 1), errs.PolicyInvalid, ReasonRecoveryScope)
	// ... and so is one that tries to change policy while rotating keys.
	b, sig := func() ([]byte, string) {
		d := e.doc(2, 1)
		d["signing_key_id"] = rec.id
		d["trust_updates"] = []any{k3.add(RolePolicy)}
		d["policy"].(map[string]any)["acknowledgment_requirements"] = []any{}
		out, s, err := Issue(rec.priv, d)
		if err != nil {
			t.Fatal(err)
		}
		return out, s
	}()
	_, err := e.m.Apply(ctx, b, sig)
	wantReject(t, err, errs.PolicyInvalid, ReasonRecoveryScope)
	// Primary compromise: the recovery key adds a new primary and revokes the old one.
	if err := e.applySigned(rec, 2, 1, k3.add(RolePolicy), upd("revoke", "org-key-1", RolePolicy)); err != nil {
		t.Fatalf("recovery rotation: %v", err)
	}
	if e.anchorStatus("org-key-1") != "revoked" || e.anchorStatus("org-key-3") != "active" {
		t.Fatal("rotation not applied")
	}
	wantReject(t, e.applySigned(k1, 3, 2), errs.PolicyInvalidSignature, ReasonKeyRevoked)
	// The new primary issues policy again; the recovery key is untouched.
	if err := e.applySigned(k3, 3, 2); err != nil {
		t.Fatal(err)
	}
	// Recovery keys can be rotated, but only by a recovery key.
	rec2 := newKey("rec-2")
	wantReject(t, e.applySigned(k3, 4, 3, rec2.add(RoleRecovery)), errs.PolicyInvalid, ReasonTrustUpdate)
	wantReject(t, e.applySigned(k3, 4, 3, upd("revoke", "rec-1", RoleRecovery)), errs.PolicyInvalid, ReasonTrustUpdate)
	if err := e.applySigned(rec, 4, 3, rec2.add(RoleRecovery), upd("retire", "rec-1", RoleRecovery)); err != nil {
		t.Fatalf("recovery key rotation: %v", err)
	}
	// A recovery update that would leave no usable policy key is refused too.
	wantReject(t, e.applySigned(rec2, 5, 4, upd("revoke", "org-key-3", RolePolicy)), errs.PolicyInvalid, ReasonTrustUpdate)
}

func TestTrustUpdateLimitsAndRoleMatch(t *testing.T) {
	e := newEnv(t)
	k1 := testKey{"org-key-1", nil, e.priv}
	rec := newKey("rec-1")
	org, r := e.tenant, RoleRecovery
	e.tx(func(tx *storage.Tx) error {
		return tx.InsertTrustAnchor(ctx, &storage.TrustAnchor{ID: ids.New(), OrganizationID: &org, Kind: "organization_policy", KeyID: rec.id, Algorithm: "Ed25519",
			PublicKey: rec.pub, PublisherID: &r, Status: "active", ValidFrom: "2026-01-01T00:00:00.000Z"})
	})
	if err := e.applySigned(k1, 1, 0); err != nil {
		t.Fatal(err)
	}
	var many []map[string]any
	for i := 0; i < 17; i++ {
		many = append(many, newKey("bulk-"+strconv.Itoa(i)).add(RolePolicy))
	}
	wantReject(t, e.applySigned(k1, 2, 1, many...), errs.PolicyInvalid, ReasonTrustUpdate)
	// A recovery key addressing a policy key as if it were a recovery key.
	wantReject(t, e.applySigned(rec, 2, 1, upd("revoke", "org-key-1", RoleRecovery)), errs.PolicyInvalid, ReasonTrustUpdate)
	// A recovery key that is not a recovery key by role.
	wantReject(t, e.applySigned(k1, 2, 1, upd("revoke", "rec-1", RolePolicy)), errs.PolicyInvalid, ReasonTrustUpdate)
}

func TestPackagePublisherKeys(t *testing.T) {
	e := newEnv(t)
	k1 := testKey{"org-key-1", nil, e.priv}
	pk := newKey("pkg-key-1")
	pk2 := newKey("pkg-key-2")
	rec := newKey("rec-1")
	org, r := e.tenant, RoleRecovery
	e.tx(func(tx *storage.Tx) error {
		return tx.InsertTrustAnchor(ctx, &storage.TrustAnchor{ID: ids.New(), OrganizationID: &org, Kind: "organization_policy", KeyID: rec.id, Algorithm: "Ed25519",
			PublicKey: rec.pub, PublisherID: &r, Status: "active", ValidFrom: "2026-01-01T00:00:00.000Z"})
	})
	// A policy key adds a package publisher key.
	if err := e.applySigned(k1, 1, 0, pk.add(RolePackage)); err != nil {
		t.Fatal(err)
	}
	as, _ := e.db.Read().TrustAnchorsByKey(ctx, "pkg-key-1")
	if len(as) != 1 || as[0].Kind != "package_publisher" || RoleOf(&as[0]) != RolePackage {
		t.Fatalf("package anchor %+v", as)
	}
	// A package key can never sign a policy bundle.
	wantReject(t, e.applySigned(pk, 2, 1), errs.PolicyInvalidSignature, ReasonKeyUntrusted)
	// Only a policy key manages package keys: a recovery key cannot revoke one.
	wantReject(t, e.applySigned(rec, 2, 1, upd("revoke", "pkg-key-1", RolePackage)), errs.PolicyInvalid, ReasonTrustUpdate)
	// A package key does not count as a usable policy key: the last policy key
	// still cannot be revoked while package keys remain.
	wantReject(t, e.applySigned(k1, 2, 1, upd("revoke", "org-key-1", RolePolicy)), errs.PolicyInvalid, ReasonTrustUpdate)
	// With a second policy key present, rotation works; the package key is
	// retired with a matching role and cannot be addressed as another role.
	k2 := newKey("org-key-2")
	if err := e.applySigned(k1, 2, 1, k2.add(RolePolicy)); err != nil {
		t.Fatal(err)
	}
	if err := e.applySigned(k2, 3, 2, upd("retire", "pkg-key-1", RolePackage), upd("revoke", "org-key-1", RolePolicy)); err != nil {
		t.Fatal(err)
	}
	if e.anchorStatus("pkg-key-1") != "retired" || e.anchorStatus("org-key-1") != "revoked" {
		t.Fatal("rotation not applied")
	}
	// A retired package key can still be revoked (retirement is not final),
	// but it cannot be addressed as another role, and its identifier is never
	// reused.
	if err := e.applySigned(k2, 4, 3, upd("revoke", "pkg-key-1", RolePackage)); err != nil {
		t.Fatal(err)
	}
	if e.anchorStatus("pkg-key-1") != "revoked" {
		t.Fatal("revocation not applied")
	}
	wantReject(t, e.applySigned(k2, 5, 4, upd("revoke", "pkg-key-1", RolePolicy)), errs.PolicyInvalid, ReasonTrustUpdate)
	wantReject(t, e.applySigned(k2, 5, 4, pk.add(RolePackage)), errs.PolicyInvalid, ReasonTrustUpdate)
	// A new package key can be added.
	if err := e.applySigned(k2, 5, 4, pk2.add(RolePackage)); err != nil {
		t.Fatal(err)
	}
	if as, _ := e.db.Read().TrustAnchorsByKey(ctx, "pkg-key-2"); len(as) != 1 || as[0].Kind != "package_publisher" || as[0].Status != "active" {
		t.Fatalf("second package anchor %+v", as)
	}
}

func TestProtectedAntiRollbackCommitted(t *testing.T) {
	dir := t.TempDir()
	e := newEnv(t)
	var got []int64
	e.m.ProtectedDir = dir
	e.m.RecordProtected = func(d string, seq int64) error { got = append(got, seq); return nil }
	if err := e.applySigned(testKey{"org-key-1", nil, e.priv}, 1, 0); err != nil {
		t.Fatal(err)
	}
	if err := e.applySigned(testKey{"org-key-1", nil, e.priv}, 2, 1); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("protected record %+v", got)
	}
	// A failing recorder fails the activation: the protected state must never
	// silently fall behind the committed bundle.
	e.m.RecordProtected = func(string, int64) error { return errors.New("disk full") }
	if err := e.applySigned(testKey{"org-key-1", nil, e.priv}, 3, 2); err == nil {
		t.Fatal("activation succeeded with a failing protected recorder")
	}
}

// TestDisableOrgBehaviorPinned keeps the evaluation package's copy of the signed
// behavior value equal to the policy package's (R-27 item 5).
func TestDisableOrgBehaviorPinned(t *testing.T) {
	if evaluation.BehaviorDisableOrg != AfterDisableOrg || !afterBehaviors[AfterDisableOrg] {
		t.Fatalf("drift: %q vs %q", evaluation.BehaviorDisableOrg, AfterDisableOrg)
	}
}

// TestStorageRestrictions is R-28: storage_restrictions entries are defined and
// validated, the strictest wins, and none means no cap.
func TestStorageRestrictions(t *testing.T) {
	e := newEnv(t)
	src := Source{}
	if n, err := src.StorageLimit(ctx, e.db.Read()); err != nil || n != 0 {
		t.Fatalf("no bundle: %d %v", n, err)
	}
	entry := func(id string, n int64) map[string]any {
		return map[string]any{"restriction_id": id, "max_total_bytes": n}
	}
	bad := func(name string, entries ...any) {
		t.Helper()
		d := e.doc(1, 0)
		d["policy"].(map[string]any)["storage_restrictions"] = entries
		if _, err := e.apply(d); ReasonOf(err) != ReasonInvalidPolicy {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad("zero cap", entry("a", 0))
	bad("negative cap", entry("a", -5))
	bad("duplicate id", entry("a", 10), entry("a", 20))
	bad("empty id", entry("", 10))
	d := e.doc(1, 0)
	d["policy"].(map[string]any)["storage_restrictions"] = []any{entry("big", 5000), entry("small", 1000)}
	if _, err := e.apply(d); err != nil {
		t.Fatal(err)
	}
	if n, err := src.StorageLimit(ctx, e.db.Read()); err != nil || n != 1000 {
		t.Fatalf("strictest wins: %d %v", n, err)
	}
	d2 := e.doc(2, 1)
	if _, err := e.apply(d2); err != nil {
		t.Fatal(err)
	}
	if n, err := src.StorageLimit(ctx, e.db.Read()); err != nil || n != 0 {
		t.Fatalf("later bundle without entries lifts the cap: %d %v", n, err)
	}
}
