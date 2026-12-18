package api

import (
	"context"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/platform"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

type authzFixture struct {
	*fixture
	owner, machine, res, other string
}

// newAuthzFixture serves the API with a real authorization engine over a
// real database (owner = the OS user running the test).
func newAuthzFixture(t *testing.T, register func(*Server)) *authzFixture {
	t.Helper()
	af := &authzFixture{machine: ids.New(), res: ids.New(), other: ids.New()}
	af.fixture = newFixture(t, DefaultLimits(), true, func(s *Server) {
		ctx := context.Background()
		sys := ids.New()
		owner, err := s.deps.DB.Read().FindPrincipalByExternal(ctx, platform.UserIDNamespace, mustUser(t))
		if err != nil || owner == nil {
			t.Fatalf("owner: %v", err)
		}
		af.owner = owner.ID
		err = s.deps.DB.WithTx(ctx, func(tx *storage.Tx) error {
			if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: sys, Type: "system", DisplayName: "core", Source: "system", Status: "active"}); err != nil {
				return err
			}
			if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: af.other, Type: "local_user", DisplayName: "other", Source: "local", Status: "active"}); err != nil {
				return err
			}
			if err := tx.InsertMachine(ctx, &storage.Machine{ID: af.machine, Fingerprint: ids.New(), Status: "active"}); err != nil {
				return err
			}
			if err := tx.SetSetting(ctx, storage.SettingAuthzGeneration, int64(1), nil); err != nil {
				return err
			}
			if err := tx.InsertResource(ctx, &storage.Resource{ID: af.res, Type: "note", OwnerPrincipalID: owner.ID, Scope: "local_shared",
				LifecycleState: "draft", TrustLevel: "locally_trusted", CreatedBy: owner.ID, UpdatedBy: owner.ID}); err != nil {
				return err
			}
			_, err := authorization.EnsureOwnerAuthority(ctx, tx, owner.ID, sys)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		s.deps.MachineID = af.machine
		s.deps.Authz = authorization.New(authorization.Options{SystemPrincipalID: sys, LocalMachineID: af.machine})
		if register != nil {
			register(s)
		}
	})
	return af
}

func mustUser(t *testing.T) string {
	u, err := platform.CurrentUserID()
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestPermissionCheck(t *testing.T) {
	f := newAuthzFixture(t, nil)
	c := f.client(t, true)
	call := func(params map[string]any) (PermissionCheckResult, error) {
		var out PermissionCheckResult
		err := c.Call(ctxT(t), "permission.check", nil, params, &out)
		return out, err
	}
	out, err := call(map[string]any{"permission": "resource.read", "resource_id": f.res})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed || out.DecisionSource == nil || *out.DecisionSource != "system_baseline" || out.ReasonCode != nil || out.AuthorizationGeneration < 1 {
		t.Fatalf("owner read: %+v", out)
	}
	// Another principal (owner holds principal.view): default deny for them.
	out, err = call(map[string]any{"permission": "resource.read", "resource_id": f.res, "principal_id": f.other})
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed || out.ReasonCode == nil || *out.ReasonCode != authorization.ReasonPermissionDenied || out.DecisionSource != nil {
		t.Fatalf("other principal: %+v", out)
	}
	// Nonexistent resource: same answer shape as an unreadable one.
	out, err = call(map[string]any{"permission": "resource.read", "resource_id": ids.New()})
	if err != nil || out.Allowed || *out.ReasonCode != authorization.ReasonPermissionDenied {
		t.Fatalf("missing resource: %+v %v", out, err)
	}
	// Scope form; organization scope unavailable in standalone mode.
	out, err = call(map[string]any{"permission": "resource.list", "scope": map[string]any{"scope_type": "organization", "scope_id": "org-1"}})
	if err != nil || out.Allowed {
		t.Fatalf("org scope in standalone: %+v %v", out, err)
	}
	for _, bad := range []map[string]any{
		{"permission": "resource.*", "resource_id": f.res},
		{"permission": "resource.read"},
		{"permission": "resource.read", "resource_id": "not-a-uuid"},
		{"permission": "resource.list", "resource_id": f.res},
		{"permission": "resource.read", "resource_id": f.res, "scope": map[string]any{"scope_type": "global"}},
		{"permission": "resource.read", "resource_id": f.res, "extra": true},
	} {
		if _, err := call(bad); errs.CodeOf(err) != errs.APIInvalidRequest {
			t.Fatalf("%v: want invalid request, got %v", bad, err)
		}
	}
}

// AUTHZ §17.1 caller-supplied identity mismatch: an envelope agent_instance_id
// not bound to the session is refused before any handler runs.
func TestAgentInstanceClaimRefused(t *testing.T) {
	ran := false
	f := newAuthzFixture(t, func(s *Server) {
		s.Register(&Method{Name: "test.protected", SelfAuthorized: true, Fn: func(context.Context, *Session, *protocol.Request) (any, error) {
			ran = true
			return map[string]any{}, nil
		}})
	})
	c := f.client(t, true)
	inst := ids.New()
	c.AgentID = &inst // claimed, never bound by Core
	err := c.Call(ctxT(t), "test.protected", nil, map[string]any{}, nil)
	wantCode(t, err, errs.APIAgentNotRegistered)
	err = c.Call(ctxT(t), "permission.check", nil, map[string]any{"permission": "resource.read", "resource_id": f.res}, nil)
	wantCode(t, err, errs.APIAgentNotRegistered)
	if ran {
		t.Fatal("handler ran for a spoofed agent identity")
	}
}

// Without an engine no protected method runs (fail closed).
func TestProtectedMethodWithoutEngineDenied(t *testing.T) {
	ran := false
	f := newFixture(t, DefaultLimits(), true, func(s *Server) {
		s.Register(&Method{Name: "test.protected", SelfAuthorized: true, Fn: func(context.Context, *Session, *protocol.Request) (any, error) {
			ran = true
			return map[string]any{}, nil
		}})
	})
	err := f.client(t, true).Call(ctxT(t), "test.protected", nil, map[string]any{}, nil)
	wantCode(t, err, errs.PermissionDenied)
	if ran {
		t.Fatal("protected handler ran without an authorization engine")
	}
}

func TestRegisterRequiresAuthorizationMode(t *testing.T) {
	for _, m := range []*Method{{Name: "x.none"}, {Name: "x.both", Public: true, SelfAuthorized: true}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s registered without exactly one authorization mode", m.Name)
				}
			}()
			NewServer(Deps{}).Register(m)
		}()
	}
}
