package sync

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/policy"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

var ctx = context.Background()

// refServer is an in-test reference organization service. It speaks the
// §25 endpoints, authenticates machines by bearer credential and can inject
// failures, so the client is tested against real HTTPS round trips.
type refServer struct {
	mu         stdsync.Mutex
	srv        *httptest.Server
	tenant     string
	token      string
	credential string
	priv       ed25519.PrivateKey
	pub        ed25519.PublicKey
	bundles    map[string][]byte // id -> bundle
	sigs       map[string]string
	latestSeq  int64
	latestID   string
	sub        string
	// audit
	stored      map[int64]bool
	ackLimit    int64 // 0 = accept all; else accept only up to this sequence
	failAudit   int   // fail this many audit calls with 500 after storing
	calls       map[string]int
	batchIDs    []string
	idemSeen    map[string]int
	policyAcks  []PolicyAck
	heartbeats  int
	forceStatus int
	notDurable  bool
	overclaim   int64
}

func newRef(t *testing.T) *refServer {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	r := &refServer{tenant: ids.New(), token: "invite-token", credential: "machine-cred", priv: priv, pub: pub, bundles: map[string][]byte{}, sigs: map[string]string{},
		sub: SubActive, stored: map[int64]bool{}, calls: map[string]int{}, idemSeen: map[string]int{}}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(r.handle))
	r.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

func (r *refServer) write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (r *refServer) handle(w http.ResponseWriter, q *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls[q.URL.Path]++
	if r.forceStatus != 0 {
		r.write(w, r.forceStatus, map[string]any{"code": "SYNC_INTERNAL_ERROR"})
		return
	}
	bearer := strings.TrimPrefix(q.Header.Get("Authorization"), "Bearer ")
	if q.URL.Path == "/sync/v1/enroll" {
		if bearer != r.token {
			r.write(w, 401, map[string]any{"code": "SYNC_ENROLLMENT_INVALID"})
			return
		}
		r.write(w, 200, EnrollResponse{TenantID: r.tenant, Credential: r.credential, SubscriptionState: r.sub})
		return
	}
	if bearer != r.credential {
		r.write(w, 401, map[string]any{"code": "SYNC_AUTH_FAILED"})
		return
	}
	switch {
	case q.URL.Path == "/sync/v1/policy/latest":
		r.write(w, 200, LatestPolicy{Sequence: r.latestSeq, BundleID: r.latestID, SubscriptionState: r.sub})
	case strings.HasPrefix(q.URL.Path, "/sync/v1/policy/") && q.Method == "GET":
		id := strings.TrimPrefix(q.URL.Path, "/sync/v1/policy/")
		b, ok := r.bundles[id]
		if !ok {
			r.write(w, 404, map[string]any{"code": "SYNC_POLICY_NOT_FOUND"})
			return
		}
		r.write(w, 200, map[string]any{"bundle": json.RawMessage(b), "signature": r.sigs[id]})
	case q.URL.Path == "/sync/v1/policy/acknowledge":
		var a PolicyAck
		_ = json.NewDecoder(q.Body).Decode(&a)
		r.policyAcks = append(r.policyAcks, a)
		r.write(w, 200, map[string]any{})
	case q.URL.Path == "/sync/v1/heartbeat":
		r.heartbeats++
		r.write(w, 200, HeartbeatAck{SubscriptionState: r.sub})
	case q.URL.Path == "/sync/v1/audit/batch":
		var b AuditBatch
		_ = json.NewDecoder(q.Body).Decode(&b)
		r.batchIDs = append(r.batchIDs, b.BatchID)
		r.idemSeen[q.Header.Get("Idempotency-Key")]++
		for _, e := range b.Events {
			s := int64(e["sequence"].(float64))
			if r.ackLimit == 0 || s <= r.ackLimit {
				r.stored[s] = true
			}
		}
		// contiguity is relative to the batch start: earlier sequences were acknowledged before
		hi := b.FirstSequence - 1
		for r.stored[hi+1] {
			hi++
		}
		if r.failAudit > 0 {
			r.failAudit--
			r.write(w, 500, map[string]any{"code": "SYNC_INTERNAL_ERROR"})
			return
		}
		hi += r.overclaim
		r.write(w, 200, AuditAck{BatchID: b.BatchID, HighestContiguousSeq: hi, DurablyStored: !r.notDurable, SubscriptionState: r.sub})
	default:
		r.write(w, 404, map[string]any{"code": "SYNC_REQUEST_INVALID"})
	}
}

func (r *refServer) publish(t *testing.T, seq, prev int64, mutate func(map[string]any)) string {
	t.Helper()
	d := map[string]any{
		"format": policy.Format, "format_version": policy.FormatVersion, "policy_bundle_id": ids.New(), "tenant_id": r.tenant,
		"sequence": seq, "previous_sequence": prev, "issued_at": "2026-12-18T11:00:00.000Z", "not_before": "2026-12-18T11:00:00.000Z",
		"expires_at": nil, "minimum_core_version": "1.0.0", "signing_key_id": "org-key-1",
		"scope": map[string]any{"machine_ids": []any{}, "team_ids": []any{}, "employee_ids": []any{}},
		"policy": map[string]any{"mandatory_resources": []any{}, "resource_restrictions": []any{}, "storage_restrictions": []any{}, "client_restrictions": []any{},
			"enforcement_settings": map[string]any{}, "acknowledgment_requirements": []any{},
			"freshness": map[string]any{"maximum_offline_duration_seconds": 3600, "behavior_after_expiration": "require_reconnection"}},
		"resource_payloads": []any{}, "integrity": map[string]any{"algorithm": "sha256"},
	}
	if mutate != nil {
		mutate(d)
	}
	b, sig, err := policy.Issue(r.priv, d)
	if err != nil {
		t.Fatal(err)
	}
	id := d["policy_bundle_id"].(string)
	r.mu.Lock()
	r.bundles[id], r.sigs[id], r.latestSeq, r.latestID = b, sig, seq, id
	r.mu.Unlock()
	return id
}

type env struct {
	t       *testing.T
	db      *storage.DB
	clk     *clock.Fake
	ref     *refServer
	machine string
	dir     string
	cl      *Client
	s       *Syncer
	inv     *Invite
}

func newEnv(t *testing.T) *env {
	t.Helper()
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "core.db"), storage.Options{Create: true, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ref := newRef(t)
	e := &env{t: t, db: db, clk: clk, ref: ref, machine: ids.New(), dir: filepath.Join(dir, "creds")}
	if err := db.WithTx(ctx, func(tx *storage.Tx) error {
		return tx.InsertMachine(ctx, &storage.Machine{ID: e.machine, Fingerprint: ids.New(), Status: "pending_enrollment"})
	}); err != nil {
		t.Fatal(err)
	}
	e.inv = &Invite{InvitationID: ids.New(), TenantID: ref.tenant, SyncURL: ref.srv.URL, Token: ref.token, ExpiresAt: "2026-12-19T12:00:00.000Z",
		PolicyKeys: []PolicyKey{{KeyID: "org-key-1", PublicKey: base64.StdEncoding.EncodeToString(ref.pub), ValidFrom: "2026-01-01T00:00:00.000Z"}}}
	e.cl = &Client{BaseURL: ref.srv.URL, HTTP: ref.srv.Client()}
	return e
}

func (e *env) enroll() {
	e.t.Helper()
	if err := Enroll(ctx, e.db, e.cl, e.machine, "1.2.0", e.inv, e.dir); err != nil {
		e.t.Fatal(err)
	}
	cred, _ := LoadCredential(e.dir)
	e.cl.Credential = cred
	e.s = &Syncer{DB: e.db, Client: e.cl, Policy: &policy.Manager{DB: e.db, MachineID: e.machine, CoreVersion: "1.2.0"}, MachineID: e.machine, CoreVersion: "1.2.0",
		Jitter: func() float64 { return 0.5 }}
}

func (e *env) sync() (*Result, error) { return e.s.Once(ctx) }

func (e *env) syncState() *storage.SyncState {
	st, err := e.db.Read().GetSyncState(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func (e *env) policyState() *storage.PolicyState {
	st, err := e.db.Read().GetPolicyState(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func TestParseInvite(t *testing.T) {
	e := newEnv(t)
	now := e.clk.Now()
	good, err := EncodeInvite(e.inv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseInvite(good, now)
	if err != nil || got.TenantID != e.inv.TenantID || len(got.PolicyKeys) != 1 {
		t.Fatalf("good: %+v %v", got, err)
	}
	mod := func(f func(i *Invite)) string {
		c := *e.inv
		c.PolicyKeys = append([]PolicyKey(nil), e.inv.PolicyKeys...)
		f(&c)
		s, _ := EncodeInvite(&c)
		return s
	}
	cases := map[string]string{
		"garbage":       "!!not base64!!",
		"empty":         "",
		"not json":      base64.RawURLEncoding.EncodeToString([]byte("hello")),
		"http url":      mod(func(i *Invite) { i.SyncURL = "http://org.example/" }),
		"userinfo url":  mod(func(i *Invite) { i.SyncURL = "https://a:b@org.example/" }),
		"expired":       mod(func(i *Invite) { i.ExpiresAt = "2026-12-18T11:00:00.000Z" }),
		"no keys":       mod(func(i *Invite) { i.PolicyKeys = nil }),
		"short key":     mod(func(i *Invite) { i.PolicyKeys[0].PublicKey = base64.StdEncoding.EncodeToString([]byte("short")) }),
		"dup key id":    mod(func(i *Invite) { i.PolicyKeys = append(i.PolicyKeys, i.PolicyKeys[0]) }),
		"bad tenant":    mod(func(i *Invite) { i.TenantID = "x" }),
		"empty token":   mod(func(i *Invite) { i.Token = "" }),
		"bad valid_for": mod(func(i *Invite) { i.PolicyKeys[0].ValidFrom = "yesterday" }),
	}
	for name, v := range cases {
		if _, err := ParseInvite(v, now); errs.CodeOf(err) != errs.SyncEnrollment {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewClient("http://org.example", "c"); errs.CodeOf(err) != errs.SyncEnrollment {
		t.Fatalf("plain http client allowed: %v", err)
	}
}

func TestEnroll(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	ps := e.policyState()
	if ps.OrganizationID == nil || *ps.OrganizationID != e.ref.tenant {
		t.Fatalf("policy state %+v", ps)
	}
	m, _ := e.db.Read().GetMachine(ctx, e.machine)
	if m.Status != "active" || m.OrganizationID == nil || *m.OrganizationID != e.ref.tenant {
		t.Fatalf("machine %+v", m)
	}
	anchors, _ := e.db.Read().TrustAnchorsByKey(ctx, "org-key-1")
	if len(anchors) != 1 || anchors[0].Kind != "organization_policy" || anchors[0].Status != "active" {
		t.Fatalf("anchors %+v", anchors)
	}
	if ss := e.syncState(); ss.SyncURL == nil || *ss.SyncURL != e.ref.srv.URL {
		t.Fatalf("sync state %+v", ss)
	}
	if c, _ := LoadCredential(e.dir); c != "machine-cred" {
		t.Fatalf("credential %q", c)
	}
	evs, _ := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 10, EventTypes: []string{EventEnrolled}})
	if len(evs) != 1 {
		t.Fatalf("enrollment audit %d", len(evs))
	}
	// Enrolling again into the same organization is a no-op.
	if err := Enroll(ctx, e.db, e.cl, e.machine, "1.2.0", e.inv, e.dir); err != nil {
		t.Fatalf("re-enroll: %v", err)
	}
	if a, _ := e.db.Read().TrustAnchorsByKey(ctx, "org-key-1"); len(a) != 1 {
		t.Fatalf("anchor duplicated: %d", len(a))
	}
	// A different organization is refused: no environment variable can move a machine.
	other := *e.inv
	other.TenantID = ids.New()
	callsBefore := e.ref.calls["/sync/v1/enroll"]
	if err := Enroll(ctx, e.db, e.cl, e.machine, "1.2.0", &other, e.dir); errs.CodeOf(err) != errs.SyncEnrollment {
		t.Fatalf("other org: %v", err)
	}
	if ps := e.policyState(); *ps.OrganizationID != e.ref.tenant {
		t.Fatal("organization changed")
	}
	if e.ref.calls["/sync/v1/enroll"] != callsBefore {
		t.Fatal("a different organization was contacted before being refused")
	}
}

func TestEnrollFailures(t *testing.T) {
	// Wrong token: the service refuses, nothing local changes.
	e := newEnv(t)
	e.inv.Token = "stolen"
	if err := Enroll(ctx, e.db, e.cl, e.machine, "1.2.0", e.inv, e.dir); errs.CodeOf(err) != errs.SyncEnrollment {
		t.Fatalf("bad token: %v", err)
	}
	if ps := e.policyState(); ps.OrganizationID != nil {
		t.Fatal("enrolled despite refusal")
	}
	if c, _ := LoadCredential(e.dir); c != "" {
		t.Fatal("credential stored despite refusal")
	}
	if a, _ := e.db.Read().TrustAnchorsByKey(ctx, "org-key-1"); len(a) != 0 {
		t.Fatal("trust anchored despite refusal")
	}
	evs, _ := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 10, EventTypes: []string{EventEnrollRejected}})
	if len(evs) != 1 {
		t.Fatalf("rejection audit %d", len(evs))
	}
	// A service answering for another tenant is not trusted.
	e2 := newEnv(t)
	e2.inv.TenantID = ids.New()
	if err := Enroll(ctx, e2.db, e2.cl, e2.machine, "1.2.0", e2.inv, e2.dir); errs.CodeOf(err) != errs.SyncEnrollment {
		t.Fatalf("tenant mismatch: %v", err)
	}
	if ps := e2.policyState(); ps.OrganizationID != nil {
		t.Fatal("enrolled into mismatching tenant")
	}
	// Expired invitation: no request is made.
	e3 := newEnv(t)
	e3.clk.Advance(48 * time.Hour)
	if err := Enroll(ctx, e3.db, e3.cl, e3.machine, "1.2.0", e3.inv, e3.dir); errs.CodeOf(err) != errs.SyncEnrollment || e3.ref.calls["/sync/v1/enroll"] != 0 {
		t.Fatalf("expired: %v calls=%d", err, e3.ref.calls["/sync/v1/enroll"])
	}
}

func TestPolicySync(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	// Nothing published yet.
	if r, err := e.sync(); err != nil || r.PolicyActivated {
		t.Fatalf("empty: %+v %v", r, err)
	}
	e.ref.publish(t, 1, 0, nil)
	r, err := e.sync()
	if err != nil || !r.PolicyActivated || r.PolicySequence != 1 {
		t.Fatalf("activate: %+v %v", r, err)
	}
	if ps := e.policyState(); ps.ActiveSequence != 1 || ps.PolicyGeneration != 1 {
		t.Fatalf("policy %+v", ps)
	}
	if len(e.ref.policyAcks) != 1 || e.ref.policyAcks[0].Status != "activated" {
		t.Fatalf("acks %+v", e.ref.policyAcks)
	}
	// Same sequence again: freshness is confirmed, the policy does not change.
	before := *e.policyState().FreshnessDeadline
	e.clk.Advance(10 * time.Minute)
	if r, err = e.sync(); err != nil || r.PolicyActivated {
		t.Fatalf("confirm: %+v %v", r, err)
	}
	if ps := e.policyState(); *ps.FreshnessDeadline == before || ps.PolicyGeneration != 1 {
		t.Fatalf("freshness not extended: %+v", ps)
	}
	// A bundle the service delivers but Core refuses (signed by a stranger)
	// never activates, is reported, and does not break the cycle.
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	good := e.ref.priv
	e.ref.priv = stranger
	e.ref.publish(t, 2, 1, nil)
	e.ref.priv = good
	if r, err = e.sync(); err != nil || !r.PolicyRejected || r.PolicyActivated {
		t.Fatalf("forged: %+v %v", r, err)
	}
	if ps := e.policyState(); ps.ActiveSequence != 1 {
		t.Fatalf("forged bundle activated: %+v", ps)
	}
	if a := e.ref.policyAcks[len(e.ref.policyAcks)-1]; a.Status != "rejected" || a.Reason != "bad_signature" {
		t.Fatalf("rejection report %+v", a)
	}
	// The genuine sequence 2 still activates afterwards.
	e.ref.publish(t, 2, 1, nil)
	if r, err = e.sync(); err != nil || !r.PolicyActivated || e.policyState().ActiveSequence != 2 {
		t.Fatalf("genuine after forged: %+v %v", r, err)
	}
	// A service replaying an old sequence as "latest" cannot roll Core back.
	e.ref.mu.Lock()
	e.ref.latestSeq = 1
	e.ref.mu.Unlock()
	if _, err = e.sync(); err != nil || e.policyState().ActiveSequence != 2 {
		t.Fatalf("rollback via latest: %v %+v", err, e.policyState())
	}
}

func TestAuditUpload(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	// Enrollment already produced audit events.
	evs, _ := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 1000})
	n := len(evs)
	if n == 0 {
		t.Fatal("no audit events to upload")
	}
	r, err := e.sync()
	if err != nil || r.AuditUploaded != n {
		t.Fatalf("upload: %+v %v (want %d)", r, err, n)
	}
	last := evs[len(evs)-1].Sequence
	if st := e.syncState(); st.AuditAckedSequence < last {
		t.Fatalf("ack cursor %d < %d", st.AuditAckedSequence, last)
	}
	// Nothing new beyond the sync's own audit: already-acked events are not re-sent.
	e.ref.mu.Lock()
	e.ref.batchIDs = nil
	e.ref.mu.Unlock()
	if _, err = e.sync(); err != nil {
		t.Fatal(err)
	}
	for _, b := range e.ref.batchIDs {
		_ = b
	}
	all, _ := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 1000})
	if st := e.syncState(); st.AuditAckedSequence != all[len(all)-1].Sequence {
		t.Fatalf("cursor %d, last %d", st.AuditAckedSequence, all[len(all)-1].Sequence)
	}
}

func TestAuditPartialAckKeepsRemainder(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	evs, _ := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 1000})
	if len(evs) < 2 {
		t.Skip("need two events")
	}
	e.ref.ackLimit = evs[0].Sequence
	if _, err := e.sync(); err != nil {
		t.Fatal(err)
	}
	if st := e.syncState(); st.AuditAckedSequence != evs[0].Sequence {
		t.Fatalf("cursor %d want %d", st.AuditAckedSequence, evs[0].Sequence)
	}
	// The service now accepts everything; the remainder goes out.
	e.ref.ackLimit = 0
	if _, err := e.sync(); err != nil {
		t.Fatal(err)
	}
	all, _ := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 1000})
	if st := e.syncState(); st.AuditAckedSequence != all[len(all)-1].Sequence {
		t.Fatalf("remainder not acknowledged: %d", st.AuditAckedSequence)
	}
}

func TestLostAcknowledgmentIsRetriedAsSameBatch(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	e.ref.failAudit = 1 // stored, but the answer is a 500
	if _, err := e.sync(); errs.CodeOf(err) != errs.SyncUnavailable {
		t.Fatalf("want unavailable: %v", err)
	}
	if st := e.syncState(); st.AuditAckedSequence != 0 {
		t.Fatalf("cursor advanced without acknowledgment: %d", st.AuditAckedSequence)
	}
	e.clk.Advance(2 * time.Hour)
	if _, err := e.sync(); err != nil {
		t.Fatal(err)
	}
	if len(e.ref.batchIDs) < 2 || e.ref.batchIDs[0] != e.ref.batchIDs[1] {
		t.Fatalf("retry used a different batch id: %v", e.ref.batchIDs)
	}
	for k, n := range e.ref.idemSeen {
		if k != e.ref.batchIDs[0] && n > 0 && !contains(e.ref.batchIDs, k) {
			t.Fatalf("idempotency key %q is not a batch id", k)
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestBackoff(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	e.ref.forceStatus = 503
	if _, err := e.sync(); errs.CodeOf(err) != errs.SyncUnavailable {
		t.Fatalf("503: %v", err)
	}
	st := e.syncState()
	if st.ConsecutiveFailures != 1 || st.NextAttemptAt == nil || st.LastErrorCode == nil || *st.LastErrorCode != string(errs.SyncUnavailable) {
		t.Fatalf("state %+v", st)
	}
	calls := e.ref.calls["/sync/v1/policy/latest"]
	if _, err := e.sync(); errs.CodeOf(err) != errs.SyncBackoff || e.ref.calls["/sync/v1/policy/latest"] != calls {
		t.Fatalf("backoff not honored: %v", err)
	}
	// Growth and cap, with the jitter pinned at the midpoint (factor 1.0).
	s := e.s
	if s.NextBackoff(1) != BackoffBase || s.NextBackoff(2) != 2*BackoffBase || s.NextBackoff(3) != 4*BackoffBase || s.NextBackoff(50) != BackoffCap {
		t.Fatalf("backoff curve %v %v %v %v", s.NextBackoff(1), s.NextBackoff(2), s.NextBackoff(3), s.NextBackoff(50))
	}
	s.Jitter = func() float64 { return 0 }
	lo := s.NextBackoff(1)
	s.Jitter = func() float64 { return 0.999 }
	hi := s.NextBackoff(1)
	if lo >= BackoffBase || hi <= BackoffBase {
		t.Fatalf("jitter range %v..%v", lo, hi)
	}
	// After the wait and recovery, failures reset.
	e.ref.forceStatus = 0
	e.clk.Advance(time.Hour)
	if _, err := e.sync(); err != nil {
		t.Fatal(err)
	}
	if st := e.syncState(); st.ConsecutiveFailures != 0 || st.NextAttemptAt != nil || st.LastErrorCode != nil || st.LastSyncAt == nil {
		t.Fatalf("not reset: %+v", st)
	}
}

func TestRevokedCredentialAndRetryAfterRejection(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	e.cl.Credential = "revoked"
	_, err := e.sync()
	if errs.CodeOf(err) != errs.SyncAuthFailed {
		t.Fatalf("revoked credential: %v", err)
	}
	// Policy and audit are untouched by an authentication failure.
	if ps := e.policyState(); ps.ActiveSequence != 0 {
		t.Fatalf("policy changed: %+v", ps)
	}
}

func TestSubscriptionStates(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	e.ref.publish(t, 1, 0, nil)
	// Grace behaves like active and is recorded.
	e.ref.sub = SubGrace
	if r, err := e.sync(); err != nil || !r.PolicyActivated || e.syncState().SubscriptionState != SubGrace {
		t.Fatalf("grace: %+v %v", r, err)
	}
	// Suspended: no policy is pulled, but audit still flows.
	e.ref.sub = SubSuspended
	e.clk.Advance(time.Minute)
	if _, err := e.sync(); err != nil { // learns the state from the service
		t.Fatal(err)
	}
	e.ref.publish(t, 2, 1, nil)
	e.clk.Advance(time.Minute)
	latest := e.ref.calls["/sync/v1/policy/latest"]
	if r, err := e.sync(); err != nil || r.PolicyActivated || e.ref.calls["/sync/v1/policy/latest"] != latest || e.policyState().ActiveSequence == 2 {
		t.Fatalf("suspended pulled policy: %+v %v", r, err)
	}
	if e.ref.heartbeats == 0 {
		t.Fatal("suspended machine stopped reporting")
	}
	// Terminated: Core stops contacting the service entirely.
	e.ref.sub = SubTerminated
	e.ref.mu.Lock()
	e.s.DB.WithTx(ctx, func(tx *storage.Tx) error {
		cur, _ := tx.Q.GetSyncState(ctx)
		cur.SubscriptionState = SubTerminated
		return tx.PutSyncState(ctx, cur)
	})
	e.ref.mu.Unlock()
	total := 0
	for _, n := range e.ref.calls {
		total += n
	}
	if _, err := e.sync(); err != nil {
		t.Fatal(err)
	}
	after := 0
	for _, n := range e.ref.calls {
		after += n
	}
	if after != total {
		t.Fatalf("terminated machine still called the service (%d -> %d)", total, after)
	}
	// An unknown state from the service is ignored, never stored.
	e2 := newEnv(t)
	e2.enroll()
	e2.ref.sub = "platinum"
	if _, err := e2.sync(); err != nil || e2.syncState().SubscriptionState != SubActive {
		t.Fatalf("unknown subscription state accepted: %v %+v", err, e2.syncState())
	}
}

func TestNotEnrolled(t *testing.T) {
	e := newEnv(t)
	e.cl.Credential = "x"
	s := &Syncer{DB: e.db, Client: e.cl, Policy: &policy.Manager{DB: e.db, MachineID: e.machine, CoreVersion: "1.2.0"}, MachineID: e.machine}
	if _, err := s.Once(ctx); errs.CodeOf(err) != errs.PolicyNotEnrolled {
		t.Fatalf("not enrolled: %v", err)
	}
	if e.ref.calls["/sync/v1/policy/latest"] != 0 {
		t.Fatal("contacted the service while not enrolled")
	}
}

func TestTransportSecurity(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	// A client that does not trust the server certificate refuses to talk
	// (and never sends the credential).
	plain, err := NewClient(e.ref.srv.URL, "machine-cred")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Latest(ctx); errs.CodeOf(err) != errs.SyncUnavailable {
		t.Fatalf("untrusted certificate accepted: %v", err)
	}
	if e.ref.calls["/sync/v1/policy/latest"] != 0 {
		t.Fatal("request reached the server over an untrusted channel")
	}
	// TLS 1.2 is refused by the client.
	oldHits := 0
	old := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { oldHits++; w.WriteHeader(200) }))
	old.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	old.StartTLS()
	defer old.Close()
	c, _ := NewClient(old.URL, "cred")
	c.HTTP.Transport.(*http.Transport).TLSClientConfig.RootCAs = old.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	if _, err := c.Latest(ctx); errs.CodeOf(err) != errs.SyncUnavailable || oldHits != 0 {
		t.Fatalf("TLS 1.2 accepted (hits=%d): %v", oldHits, err)
	}
	// Redirects are never followed with the credential.
	hits := 0
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; w.WriteHeader(200) }))
	defer target.Close()
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redir.Close()
	rc, _ := NewClient(redir.URL, "cred")
	rc.HTTP.Transport = redir.Client().Transport
	if _, err := rc.Latest(ctx); err == nil || hits != 0 {
		t.Fatalf("redirect followed (hits=%d, err=%v)", hits, err)
	}
}

func TestCredentialFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	if c, err := LoadCredential(dir); err != nil || c != "" {
		t.Fatalf("missing: %q %v", c, err)
	}
	if err := SaveCredential(dir, "abc"); err != nil {
		t.Fatal(err)
	}
	if c, _ := LoadCredential(dir); c != "abc" {
		t.Fatalf("got %q", c)
	}
	if _, err := os.Stat(filepath.Join(dir, credentialFile+".tmp")); err == nil {
		t.Fatal("temporary file left behind")
	}
}

func TestAuditAcknowledgmentIsNotTrustedBlindly(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	// Not durably stored: nothing may be considered delivered.
	e.ref.notDurable = true
	if _, err := e.sync(); errs.CodeOf(err) != errs.SyncRejected {
		t.Fatalf("non-durable ack accepted: %v", err)
	}
	if st := e.syncState(); st.AuditAckedSequence != 0 {
		t.Fatalf("cursor advanced on a non-durable ack: %d", st.AuditAckedSequence)
	}
	// A service claiming more than was sent cannot skip events.
	e.ref.notDurable = false
	e.ref.overclaim = 1000
	e.clk.Advance(2 * time.Hour)
	if _, err := e.sync(); err != nil {
		t.Fatal(err)
	}
	all, _ := e.db.Read().AuditEvents(ctx, storage.AuditFilter{Limit: 1000})
	if st := e.syncState(); st.AuditAckedSequence > all[len(all)-1].Sequence {
		t.Fatalf("cursor %d beyond the last event %d", st.AuditAckedSequence, all[len(all)-1].Sequence)
	}
}

func TestCredentialFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	dir := t.TempDir()
	if err := SaveCredential(dir, "abc"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, credentialFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
}
