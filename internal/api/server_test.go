package api

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/features"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/ipc"
	"github.com/NMBR5sgit/Synlibra/internal/platform"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

type fixture struct {
	db     *storage.DB
	srv    *Server
	ep     string
	health atomic.Pointer[storage.IntegrityReport]
	cancel context.CancelFunc
	done   chan error
	me     string
}

func endpoint(t *testing.T) string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\synlibra-apitest-` + ids.New()
	}
	dir, err := os.MkdirTemp("/tmp", "syn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "run", "c.sock")
}

// newFixture starts a server; register (optional) adds test-only methods
// before serving. withPrincipal controls whether the OS user is enrolled.
func newFixture(t *testing.T, lim Limits, withPrincipal bool, register func(*Server)) *fixture {
	t.Helper()
	ctx := context.Background()
	db, err := storage.Open(ctx, filepath.Join(t.TempDir(), "core.db"), storage.Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	me, err := platform.CurrentUserID()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{db: db, ep: endpoint(t), me: me, done: make(chan error, 1)}
	if withPrincipal {
		f.addPrincipal(t, "local_user", me, "active")
	}
	f.health.Store(&storage.IntegrityReport{State: storage.HealthOK, Problems: []storage.Problem{}, CheckedAt: "2026-12-18T00:00:00.000Z"})
	f.srv = NewServer(Deps{DB: db, CoreVersion: "0.test", Limits: lim, Health: func() *storage.IntegrityReport { return f.health.Load() }})
	if register != nil {
		register(f.srv)
	}
	l, err := ipc.Listen(ipc.ListenConfig{Endpoint: f.ep, AllowedUserIDs: []string{me}})
	if err != nil {
		t.Fatal(err)
	}
	sctx, cancel := context.WithCancel(ctx)
	f.cancel = cancel
	go func() { f.done <- f.srv.Serve(sctx, l, 2*time.Second) }()
	t.Cleanup(func() { f.stop(t); db.Close() })
	return f
}

func (f *fixture) addPrincipal(t *testing.T, typ, ext, status string) string {
	id := ids.New()
	ns := platform.UserIDNamespace
	err := f.db.WithTx(context.Background(), func(tx *storage.Tx) error {
		return tx.InsertPrincipal(context.Background(), &storage.Principal{ID: id, Type: typ, IDNamespace: &ns, ExternalID: &ext, DisplayName: "test", Status: status})
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *fixture) stop(t *testing.T) {
	if f.cancel == nil {
		return
	}
	f.cancel()
	f.cancel = nil
	select {
	case <-f.done:
	case <-time.After(10 * time.Second):
		t.Error("server did not stop")
	}
}

func (f *fixture) raw(t *testing.T) net.Conn {
	t.Helper()
	c, err := ipc.DialTimeout(f.ep, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func (f *fixture) client(t *testing.T, hello bool) *protocol.Client {
	t.Helper()
	c := protocol.NewClient(f.raw(t))
	if hello {
		if err := c.Negotiate(ctxT(t), "test-client", "1.0.0", nil); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func wantCode(t *testing.T, err error, code errs.Code) {
	t.Helper()
	if errs.CodeOf(err) != code {
		t.Fatalf("want %s, got %v (%s)", code, err, errs.CodeOf(err))
	}
}

func envelope(method, version string, params string) []byte {
	return []byte(fmt.Sprintf(`{"protocol":"synlibra.core","protocol_version":%q,"request_id":%q,"method":%q,"agent_instance_id":null,"idempotency_key":null,"params":%s}`,
		version, ids.New(), method, params))
}

func TestHelloNegotiation(t *testing.T) {
	f := newFixture(t, DefaultLimits(), true, nil)
	c := f.client(t, true)
	h := c.Hello
	if h.SelectedProtocolVersion != "1.0" || h.CoreVersion != "0.test" || h.MaximumRequestBytes != 1<<20 ||
		h.MaximumResponseBytes != 4<<20 || h.MaximumTransferBytes != 256<<20 || !ids.IsV7(h.SessionID) {
		t.Fatalf("hello %+v", h)
	}
	if strings.Join(h.SupportedFeatures, ",") != FeatureAcknowledgment+","+FeatureAgent+","+FeatureAudit+","+FeatureChanges+","+FeatureContentTransfer+","+FeatureMaintenance+","+FeaturePackageExport+","+FeaturePackageImport+","+FeaturePermission+","+FeaturePolicy+","+FeatureEvaluateRules+","+FeatureResourceLifecycle+","+FeatureResourceRead+","+FeatureRetrieve+","+FeatureSystem {
		t.Fatalf("features advertised beyond what is implemented: %v", h.SupportedFeatures)
	}
	// A second hello on the same connection is rejected; the session stays usable.
	wantCode(t, c.Negotiate(ctxT(t), "x", "1", nil), errs.APIInvalidRequest)
	if err := c.Call(ctxT(t), "system.health", nil, map[string]any{}, nil); err != nil {
		t.Fatal(err)
	}
}

// TestFeaturesMatchCanonicalList pins the canonical feature list — used by
// the organization-sync pipeline to validate package compatibility — against
// the features the server derives from its registered methods.
func TestFeaturesMatchCanonicalList(t *testing.T) {
	f := newFixture(t, DefaultLimits(), true, nil)
	want := strings.Join(features.List(), ",")
	if got := strings.Join(f.srv.Features(), ","); got != want {
		t.Fatalf("canonical feature list does not match advertised features:\n canonical: %s\n advertised:  %s", want, got)
	}
}

func TestHelloRequiredAndUnknownMethod(t *testing.T) {
	f := newFixture(t, DefaultLimits(), true, nil)
	c := f.client(t, false)
	wantCode(t, c.Call(ctxT(t), "system.health", nil, map[string]any{}, nil), errs.APIHelloRequired)
	wantCode(t, c.Call(ctxT(t), "nope.method", nil, map[string]any{}, nil), errs.APIMethodNotFound)
	if err := c.Negotiate(ctxT(t), "test", "1", nil); err != nil {
		t.Fatal(err)
	}
	wantCode(t, c.Call(ctxT(t), "nope.method", nil, map[string]any{}, nil), errs.APIMethodNotFound)
}

func TestVersionUnsupportedClosesConnection(t *testing.T) {
	f := newFixture(t, DefaultLimits(), true, nil)
	c := f.client(t, false)
	err := c.Call(ctxT(t), "system.hello", nil, map[string]any{"supported_protocol_versions": []string{"9.0"},
		"client_name": "x", "client_version": "1", "supported_features": []string{}}, nil)
	wantCode(t, err, errs.APIVersionUnsupported)
	if e := errs.As(err); e.Details["supported_protocol_versions"] == nil {
		t.Fatalf("details %v", e.Details)
	}
	if err := c.Call(ctxT(t), "system.health", nil, map[string]any{}, nil); errs.CodeOf(err) != errs.APICancelled {
		t.Fatalf("connection should be closed, got %v", err)
	}
	// Envelope version that is not negotiable.
	c2 := f.client(t, false)
	r, err := c2.RoundTrip(ctxT(t), "", envelope("system.hello", "2.0", `{"supported_protocol_versions":["1.0"],"client_name":"x","client_version":"1","supported_features":[]}`))
	if err != nil || r.Error == nil || r.Error.Code != string(errs.APIVersionUnsupported) {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestMalformedRequests(t *testing.T) {
	f := newFixture(t, DefaultLimits(), true, nil)
	c := f.client(t, true)
	rid := ids.New()
	cases := map[string]struct {
		body   string
		reason string
		echoID bool
	}{
		"not json":       {`{nope`, "invalid_json", false},
		"array":          {`[1]`, "not_an_object", false},
		"duplicate key":  {`{"protocol":"synlibra.core","protocol":"synlibra.core"}`, "duplicate_key", false},
		"unknown field":  {fmt.Sprintf(`{"protocol":"synlibra.core","protocol_version":"1.0","request_id":%q,"method":"system.health","params":{},"extra":1}`, rid), "unknown_field", true},
		"missing params": {fmt.Sprintf(`{"protocol":"synlibra.core","protocol_version":"1.0","request_id":%q,"method":"system.health"}`, rid), "missing_field", true},
		"params not obj": {fmt.Sprintf(`{"protocol":"synlibra.core","protocol_version":"1.0","request_id":%q,"method":"system.health","params":[]}`, rid), "params_not_object", true},
		"wrong protocol": {fmt.Sprintf(`{"protocol":"other","protocol_version":"1.0","request_id":%q,"method":"system.health","params":{}}`, rid), "wrong_protocol", true},
		"uuid v4 id":     {`{"protocol":"synlibra.core","protocol_version":"1.0","request_id":"3f1b6b2a-1c2d-4e5f-8a9b-0c1d2e3f4a5b","method":"system.health","params":{}}`, "request_id_not_uuidv7", false},
		"bad method":     {fmt.Sprintf(`{"protocol":"synlibra.core","protocol_version":"1.0","request_id":%q,"method":"System Health","params":{}}`, rid), "invalid_value", true},
		"short idem key": {fmt.Sprintf(`{"protocol":"synlibra.core","protocol_version":"1.0","request_id":%q,"method":"system.health","idempotency_key":"short","params":{}}`, rid), "invalid_value", true},
		"unknown param":  {string(envelope("system.health", "1.0", `{"x":1}`)), "unknown_field", false},
		"too deep":       {string(envelope("system.health", "1.0", strings.Repeat(`{"a":`, 70)+"1"+strings.Repeat("}", 70))), "too_deep", false},
		"invalid utf8":   {"{\"protocol\":\"\xff\"}", "invalid_utf8", false},
		"trailing data":  {string(envelope("system.health", "1.0", `{}`)) + ` {}`, "trailing_data", false},
	}
	for name, tc := range cases {
		r, err := c.RoundTrip(ctxT(t), "", []byte(tc.body))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.Status != "error" || r.Error.Code != string(errs.APIInvalidRequest) || r.Error.Details["reason"] != tc.reason {
			t.Errorf("%s: %+v", name, r.Error)
			continue
		}
		if tc.echoID && (r.RequestID == nil || *r.RequestID != rid) {
			t.Errorf("%s: request id not echoed: %v", name, r.RequestID)
		}
		// Unparseable envelopes cannot be correlated: request_id must be null.
		if (name == "not json" || name == "array" || name == "duplicate key" || name == "invalid utf8") && r.RequestID != nil {
			t.Errorf("%s: unexpected request id %v", name, *r.RequestID)
		}
		if string(r.Data) != "null" {
			t.Errorf("%s: data %s", name, r.Data)
		}
	}
	// The connection survives envelope errors.
	if err := c.Call(ctxT(t), "system.health", nil, map[string]any{}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestFramingViolationsCloseConnection(t *testing.T) {
	f := newFixture(t, DefaultLimits(), true, nil)
	for name, hdr := range map[string]uint32{"oversize": 1<<20 + 1, "zero": 0} {
		conn := f.raw(t)
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, hdr)
		if _, err := conn.Write(b); err != nil {
			t.Fatal(err)
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		fb, err := ipc.ReadFrame(conn, ipc.MaxResponseBytes)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		r, _ := protocol.DecodeResponse(fb)
		want := errs.APIInvalidRequest
		if name == "oversize" {
			want = errs.APIMessageTooLarge
		}
		if r == nil || r.Error.Code != string(want) || r.RequestID != nil {
			t.Fatalf("%s: %s", name, fb)
		}
		if _, err := ipc.ReadFrame(conn, ipc.MaxResponseBytes); err == nil {
			t.Fatalf("%s: connection not closed", name)
		}
	}
}

func TestAuthentication(t *testing.T) {
	// Not enrolled: every request fails and the connection closes.
	f := newFixture(t, DefaultLimits(), false, nil)
	c := f.client(t, false)
	err := c.Negotiate(ctxT(t), "x", "1", nil)
	wantCode(t, err, errs.APIAuthenticationFailed)
	if err := c.Call(ctxT(t), "system.hello", nil, map[string]any{}, nil); errs.CodeOf(err) != errs.APICancelled {
		t.Fatalf("connection should be closed: %v", err)
	}
	// Disabled principal.
	g := newFixture(t, DefaultLimits(), false, nil)
	g.addPrincipal(t, "local_user", g.me, "disabled")
	wantCode(t, g.client(t, false).Negotiate(ctxT(t), "x", "1", nil), errs.APIAuthenticationFailed)
	// Wrong principal type (agents cannot hold a transport identity directly).
	h := newFixture(t, DefaultLimits(), false, nil)
	h.addPrincipal(t, "group", h.me, "active")
	wantCode(t, h.client(t, false).Negotiate(ctxT(t), "x", "1", nil), errs.APIAuthenticationFailed)
}

func TestHealthAndCapabilities(t *testing.T) {
	f := newFixture(t, DefaultLimits(), true, nil)
	c := f.client(t, true)
	var h HealthResult
	if err := c.Call(ctxT(t), "system.health", nil, map[string]any{}, &h); err != nil {
		t.Fatal(err)
	}
	if h.Status != "healthy" || h.Database["status"] != "healthy" || h.Database["schema_version"] != float64(storage.LatestVersion()) ||
		h.BlobStore["status"] != "healthy" || h.Policy["status"] != "not_configured" || len(h.DegradedReasons) != 0 {
		t.Fatalf("health %+v", h)
	}
	f.health.Store(&storage.IntegrityReport{State: storage.HealthDegraded, CheckedAt: "x",
		Problems: []storage.Problem{{Check: "blobs", Code: string(errs.BlobMissing), Subject: "secret-hash", Severity: storage.HealthDegraded}}})
	var raw map[string]any
	if err := c.Call(ctxT(t), "system.health", nil, map[string]any{}, &raw); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(raw)
	if raw["status"] != "degraded" || !strings.Contains(string(b), `"blob_store":{"status":"degraded"}`) || strings.Contains(string(b), "secret-hash") {
		t.Fatalf("degraded health %s", b)
	}
	var caps CapabilitiesResult
	if err := c.Call(ctxT(t), "system.capabilities", nil, map[string]any{}, &caps); err != nil {
		t.Fatal(err)
	}
	if caps.SchemaVersion != storage.LatestVersion() || caps.SupportedProtocolVersions[0] != "1.0" || len(caps.Methods) != 31 ||
		caps.SupportedResourceTypes == nil || caps.MaximumTransferBytes != 256<<20 {
		t.Fatalf("caps %+v", caps)
	}
}

// TestHealthPolicyStates proves system.health distinguishes policy currency
// (API §7.1): an enrolled machine with a fresh policy reports active, one past
// its freshness deadline reports stale, and a terminated subscription reports
// expired. The unenrolled not_configured case is TestHealthAndCapabilities.
func TestHealthPolicyStates(t *testing.T) {
	f := newFixture(t, DefaultLimits(), true, nil)
	c := f.client(t, true)
	ctx := context.Background()
	tenant := ids.New()
	bundleID := ids.New()
	future := "2099-01-01T00:00:00.000Z"
	verified := "2026-12-18T00:00:00.000Z"
	if err := f.db.WithTx(ctx, func(tx *storage.Tx) error {
		if err := tx.InsertPolicyBundle(ctx, &storage.PolicyBundle{ID: bundleID, OrganizationID: tenant, Sequence: 1,
			SchemaVersion: "1.0", IssuedAt: verified, ReceivedAt: verified, VerifiedAt: &verified, SigningKeyID: "org-key-1",
			ManifestJSON: `{"policy_bundle_id":"` + bundleID + `"}`, Signature: []byte("sig"), BundleHash: strings.Repeat("a", 64), Status: "active"}); err != nil {
			return err
		}
		return tx.PutPolicyState(ctx, &storage.PolicyState{OrganizationID: &tenant, ActiveBundleID: &bundleID, ActiveSequence: 1,
			LastVerifiedAt: &verified, FreshnessDeadline: &future})
	}); err != nil {
		t.Fatal(err)
	}
	health := func() map[string]any {
		t.Helper()
		var h HealthResult
		if err := c.Call(ctxT(t), "system.health", nil, map[string]any{}, &h); err != nil {
			t.Fatal(err)
		}
		return h.Policy
	}
	if p := health(); p["status"] != "active" || p["last_verified_at"] != verified {
		t.Fatalf("fresh policy: %+v", p)
	}
	// Past the freshness deadline: stale.
	past := "2020-01-01T00:00:00.000Z"
	if err := f.db.WithTx(ctx, func(tx *storage.Tx) error {
		st, err := tx.Q.GetPolicyState(ctx)
		if err != nil {
			return err
		}
		st.FreshnessDeadline = &past
		return tx.PutPolicyState(ctx, st)
	}); err != nil {
		t.Fatal(err)
	}
	if p := health(); p["status"] != "stale" {
		t.Fatalf("stale policy: %+v", p)
	}
	// Subscription terminated: the policy no longer applies.
	if err := f.db.WithTx(ctx, func(tx *storage.Tx) error {
		ss, err := tx.Q.GetSyncState(ctx)
		if err != nil {
			return err
		}
		ss.SubscriptionState = "terminated"
		return tx.PutSyncState(ctx, ss)
	}); err != nil {
		t.Fatal(err)
	}
	if p := health(); p["status"] != "expired" {
		t.Fatalf("expired policy: %+v", p)
	}
}

func TestRecoveryRequiredBlocksNonSystemMethods(t *testing.T) {
	f := newFixture(t, DefaultLimits(), true, func(s *Server) {
		s.Register(&Method{Public: true, Name: "test.echo", Feature: "test.echo", Fn: func(context.Context, *Session, *protocol.Request) (any, error) {
			return map[string]any{"ok": true}, nil
		}})
	})
	c := f.client(t, true)
	if err := c.Call(ctxT(t), "test.echo", nil, map[string]any{}, nil); err != nil {
		t.Fatal(err)
	}
	f.health.Store(&storage.IntegrityReport{State: storage.HealthRecoveryRequired, Problems: []storage.Problem{}})
	wantCode(t, c.Call(ctxT(t), "test.echo", nil, map[string]any{}, nil), errs.SystemRecoveryRequired)
	if err := c.Call(ctxT(t), "system.health", nil, map[string]any{}, nil); err != nil {
		t.Fatal("health must work in recovery:", err)
	}
}

func TestHandlerFailureModes(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxResponseBytes = 64 << 10
	f := newFixture(t, lim, true, func(s *Server) {
		s.Register(&Method{Public: true, Name: "test.panic", Fn: func(context.Context, *Session, *protocol.Request) (any, error) { panic("boom: secret") }})
		s.Register(&Method{Public: true, Name: "test.slow", Timeout: 50 * time.Millisecond, Fn: func(ctx context.Context, _ *Session, _ *protocol.Request) (any, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}})
		s.Register(&Method{Public: true, Name: "test.big", Fn: func(context.Context, *Session, *protocol.Request) (any, error) {
			return map[string]any{"x": strings.Repeat("a", 70<<10)}, nil
		}})
		s.Register(&Method{Public: true, Name: "test.plainerr", Fn: func(context.Context, *Session, *protocol.Request) (any, error) {
			return nil, errors.New("internal path C:\\secret")
		}})
	})
	c := f.client(t, true)
	err := c.Call(ctxT(t), "test.panic", nil, map[string]any{}, nil)
	wantCode(t, err, errs.SystemInternal)
	if strings.Contains(err.Error(), "secret") {
		t.Fatal("panic text leaked")
	}
	wantCode(t, c.Call(ctxT(t), "test.slow", nil, map[string]any{}, nil), errs.APITimeout)
	wantCode(t, c.Call(ctxT(t), "test.big", nil, map[string]any{}, nil), errs.APIMessageTooLarge)
	err = c.Call(ctxT(t), "test.plainerr", nil, map[string]any{}, nil)
	wantCode(t, err, errs.SystemInternal)
	if strings.Contains(err.Error(), "secret") {
		t.Fatal("internal error text leaked")
	}
	if err := c.Call(ctxT(t), "system.health", nil, map[string]any{}, nil); err != nil {
		t.Fatal("connection must survive handler failures:", err)
	}
}

func TestMaxConnectionsBusy(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxConnections = 1
	f := newFixture(t, lim, true, nil)
	c1 := f.client(t, true)
	conn := f.raw(t)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	fb, err := ipc.ReadFrame(conn, ipc.MaxResponseBytes)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := protocol.DecodeResponse(fb); r == nil || r.Error.Code != string(errs.APIBusy) || !r.Error.Retryable {
		t.Fatalf("busy: %s", fb)
	}
	if err := c1.Call(ctxT(t), "system.health", nil, map[string]any{}, nil); err != nil {
		t.Fatal(err)
	}
	c1.Close()
	// Slot is released once the first connection ends.
	deadline := time.Now().Add(5 * time.Second)
	for {
		c := protocol.NewClient(f.raw(t))
		if err := c.Negotiate(ctxT(t), "x", "1", nil); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("slot never released:", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestShutdownDrainsInFlight(t *testing.T) {
	started := make(chan struct{})
	f := newFixture(t, DefaultLimits(), true, func(s *Server) {
		s.Register(&Method{Public: true, Name: "test.work", Timeout: 5 * time.Second, Fn: func(ctx context.Context, _ *Session, _ *protocol.Request) (any, error) {
			close(started)
			time.Sleep(300 * time.Millisecond)
			return map[string]any{"done": ctx.Err() == nil}, nil
		}})
	})
	busy := f.client(t, true)
	idle := f.client(t, true)
	res := make(chan error, 1)
	var out map[string]any
	go func() { res <- busy.Call(ctxT(t), "test.work", nil, map[string]any{}, &out) }()
	<-started
	f.stop(t)
	if err := <-res; err != nil || out["done"] != true {
		t.Fatalf("in-flight request not completed: %v %v", err, out)
	}
	if err := idle.Call(ctxT(t), "system.health", nil, map[string]any{}, nil); err == nil {
		t.Fatal("idle connection still served after shutdown")
	}
	if _, err := ipc.DialTimeout(f.ep, 300*time.Millisecond); err == nil {
		t.Fatal("endpoint still accepting after shutdown")
	}
}

// Partial frames, slow senders, idle clients and clients that vanish
// mid-request must never wedge or crash the server.
func TestDisconnectAndTimeouts(t *testing.T) {
	lim := DefaultLimits()
	lim.IdleTimeout = 300 * time.Millisecond
	lim.FrameTimeout = 200 * time.Millisecond
	release := make(chan struct{})
	f := newFixture(t, lim, true, func(s *Server) {
		s.Register(&Method{Public: true, Name: "test.block", Timeout: 5 * time.Second, Fn: func(context.Context, *Session, *protocol.Request) (any, error) {
			<-release
			return map[string]any{}, nil
		}})
	})
	expectClosed := func(name string, conn net.Conn, within time.Duration) {
		t.Helper()
		conn.SetReadDeadline(time.Now().Add(within))
		start := time.Now()
		_, err := ipc.ReadFrame(conn, ipc.MaxResponseBytes)
		var ne net.Error
		if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("%s: server did not close the connection within %v (err %v)", name, within, err)
		}
		t.Logf("%s: closed after %v", name, time.Since(start).Round(time.Millisecond))
	}
	// 1. Partial frame then disconnect: server just drops it.
	c1 := f.raw(t)
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, 100)
	c1.Write(append(hdr, []byte(`{"proto`)...))
	c1.Close()
	// 2. Slow sender: header, then body never completes -> FrameTimeout.
	c2 := f.raw(t)
	c2.Write(append(hdr, []byte(`{"pro`)...))
	expectClosed("slow sender", c2, 3*time.Second)
	// 3. Idle connection (even after hello) -> IdleTimeout.
	expectClosed("idle", f.raw(t), 3*time.Second)
	// 4. Client disappears while its request is executing.
	req, _ := protocol.NewRequest("test.block", nil, nil, nil)
	b, _ := json.Marshal(req)
	conn4 := f.raw(t)
	cl4 := protocol.NewClient(conn4)
	if err := cl4.Negotiate(ctxT(t), "x", "1", nil); err != nil {
		t.Fatal(err)
	}
	if err := ipc.WriteFrame(conn4, b, ipc.MaxRequestBytes); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	conn4.Close()
	close(release)
	// The server is still fully functional.
	if err := f.client(t, true).Call(ctxT(t), "system.health", nil, map[string]any{}, nil); err != nil {
		t.Fatal("server unhealthy after disconnects:", err)
	}
}
