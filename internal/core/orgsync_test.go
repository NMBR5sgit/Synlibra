package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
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
