package api

import (
	"context"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

func TestAgentRegistrationAndBinding(t *testing.T) {
	f := newAuthzFixture(t, nil)
	person := f.client(t, true)
	call := func(c interface {
		Call(context.Context, string, *string, any, any) error
	}, method string, params map[string]any, out any) error {
		return c.Call(ctxT(t), method, nil, params, out)
	}
	// Validation: required fields and bounds.
	wantCode(t, call(person, "agent.register", map[string]any{"agent_type": "x"}, nil), errs.APIInvalidRequest)
	wantCode(t, call(person, "agent.register", map[string]any{"agent_type": "x", "agent_name": "n", "adapter_version": "1", "bogus": 1}, nil), errs.APIInvalidRequest)

	var reg AgentRegisterResult
	params := map[string]any{"agent_type": "example.agent", "agent_name": "Example", "adapter_version": "1.0.0",
		"requested_capabilities": []string{"resource.retrieval", "lifecycle.interception", "unknown.thing"},
		"host_profile":           map[string]any{"host_version": "1", "supported_events": []string{"before_request"}}}
	key := "reg-" + ids.New()
	if err := person.Call(ctxT(t), "agent.register", &key, params, &reg); err != nil {
		t.Fatal(err)
	}
	// Requests are not grants: only retrieval is granted and the level stays advisory.
	if reg.Status != "active" || reg.CapabilityLevel != 1 || len(reg.GrantedCapabilities) != 1 || reg.GrantedCapabilities[0] != "resource.retrieval" || !ids.IsV7(reg.AgentInstanceID) {
		t.Fatalf("register %+v", reg)
	}
	var again AgentRegisterResult
	if err := person.Call(ctxT(t), "agent.register", &key, params, &again); err != nil || again.AgentInstanceID != reg.AgentInstanceID {
		t.Fatalf("idempotent replay %+v %v", again, err)
	}
	if n := len(mustInstances(t, f)); n != 1 {
		t.Fatalf("replay registered %d instances", n)
	}

	// Content the person owns, to prove the agent sees only what it was granted.
	var res resources.MutationResult
	if err := call(person, "resource.create", map[string]any{"document": factDocument("Shared", "[]"), "expected_scope": "personal", "change_reason": "t"}, &res); err != nil {
		t.Fatal(err)
	}

	// An unbound session cannot use agent methods; naming an unknown instance is refused.
	wantCode(t, call(person, "agent.heartbeat", map[string]any{}, nil), errs.APIAgentNotRegistered)
	other := f.client(t, true)
	bad := ids.New()
	other.AgentID = &bad
	wantCode(t, call(other, "agent.get_status", map[string]any{}, nil), errs.APIAgentNotRegistered)

	// A session that names its registered instance is bound to it.
	agent := f.client(t, true)
	agent.AgentID = &reg.AgentInstanceID
	var st AgentStatusResult
	if err := call(agent, "agent.get_status", map[string]any{}, &st); err != nil || st.AgentInstanceID != reg.AgentInstanceID || st.CapabilityLevel != 1 || st.LastSeenAt != nil {
		t.Fatalf("status %+v %v", st, err)
	}
	var hb AgentHeartbeatResult
	if err := call(agent, "agent.heartbeat", map[string]any{}, &hb); err != nil || hb.AgentInstanceID != reg.AgentInstanceID || hb.ServerTime == "" {
		t.Fatalf("heartbeat %+v %v", hb, err)
	}
	if err := call(agent, "agent.get_status", map[string]any{}, &st); err != nil || st.LastSeenAt == nil {
		t.Fatalf("liveness not recorded %+v %v", st, err)
	}
	// The agent can list and read what it was granted, and nothing it was not.
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := call(agent, "resource.list", map[string]any{}, &list); err != nil {
		t.Fatalf("agent list: %v", err)
	}
	wantCode(t, call(agent, "resource.create", map[string]any{"document": factDocument("Nope", "[]"), "expected_scope": "personal", "change_reason": "t"}, nil), errs.PermissionDenied)
	wantCode(t, call(agent, "agent.register", map[string]any{"agent_type": "x", "agent_name": "n", "adapter_version": "1"}, nil), errs.PermissionDenied)
	wantCode(t, call(agent, "audit.get_events", map[string]any{}, nil), errs.PermissionDenied)
	// A bound session cannot switch to another instance.
	var second AgentRegisterResult
	if err := call(person, "agent.register", map[string]any{"agent_type": "b", "agent_name": "B", "adapter_version": "1"}, &second); err != nil {
		t.Fatal(err)
	}
	agent.AgentID = &second.AgentInstanceID
	wantCode(t, call(agent, "agent.get_status", map[string]any{}, nil), errs.APIAgentNotRegistered)
	agent.AgentID = &reg.AgentInstanceID

	// Revocation takes effect on the very next request.
	if err := f.srv.deps.DB.WithTx(context.Background(), func(tx *storage.Tx) error {
		return tx.UpdateAgentInstance(context.Background(), reg.AgentInstanceID, "revoked", 1, reg.GrantedCapabilities)
	}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, call(agent, "agent.heartbeat", map[string]any{}, nil), errs.APIAgentRevoked)
	fresh := f.client(t, true)
	fresh.AgentID = &reg.AgentInstanceID
	wantCode(t, call(fresh, "agent.get_status", map[string]any{}, nil), errs.APIAgentRevoked)

	evs, err := f.srv.deps.DB.Read().AuditEvents(context.Background(), storage.AuditFilter{Limit: 10, EventTypes: []string{"agent.registered"}})
	if err != nil || len(evs) != 2 {
		t.Fatalf("registration audit %d %v", len(evs), err)
	}
}

func mustInstances(t *testing.T, f *authzFixture) []*storage.AgentInstance {
	t.Helper()
	l, err := f.srv.deps.DB.Read().ListAgentInstances(context.Background(), f.srv.deps.MachineID)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestBindAgentRefusals(t *testing.T) {
	f := newAuthzFixture(t, nil)
	ctx := context.Background()
	reg := func(user, machine, status string) string {
		p, inst := ids.New(), ids.New()
		if err := f.srv.deps.DB.WithTx(ctx, func(tx *storage.Tx) error {
			if machine != f.machine {
				if err := tx.InsertMachine(ctx, &storage.Machine{ID: machine, Fingerprint: ids.New(), Status: "active"}); err != nil {
					return err
				}
			}
			if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: p, Type: "agent", DisplayName: "a", Source: "local", Status: "active"}); err != nil {
				return err
			}
			return tx.InsertAgentInstance(ctx, &storage.AgentInstance{ID: inst, PrincipalID: p, UserPrincipalID: user, MachineID: machine, AgentType: "t",
				AgentName: "a", AdapterVersion: "1", CoreAPIVersion: "1.0", CapabilityLevel: 1, Status: status})
		}); err != nil {
			t.Fatal(err)
		}
		return inst
	}
	bind := func(person, inst string) (*Session, error) {
		s := &Session{ID: ids.New(), PrincipalID: person, Negotiated: true}
		return s, f.srv.bindAgent(ctx, s, inst)
	}
	if s, err := bind(f.owner, reg(f.owner, f.machine, "active")); err != nil || s.AgentInstanceID == "" {
		t.Fatalf("valid bind: %v", err)
	}
	// Another person's instance, another machine's instance and a revoked one never bind.
	for name, c := range map[string]struct {
		person, inst string
		want         errs.Code
	}{
		"other person":  {f.other, reg(f.owner, f.machine, "active"), errs.APIAgentNotRegistered},
		"other machine": {f.owner, reg(f.owner, ids.New(), "active"), errs.APIAgentNotRegistered},
		"revoked":       {f.owner, reg(f.owner, f.machine, "revoked"), errs.APIAgentRevoked},
		"unknown":       {f.owner, ids.New(), errs.APIAgentNotRegistered},
	} {
		s, err := bind(c.person, c.inst)
		if errs.CodeOf(err) != c.want || s.AgentInstanceID != "" || s.AgentPrincipalID != "" {
			t.Errorf("%s: %v bound=%q", name, err, s.AgentInstanceID)
		}
	}
}
