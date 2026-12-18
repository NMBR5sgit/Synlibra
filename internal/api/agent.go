package api

import (
	"context"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// FeatureAgent advertises agent registration and liveness (API §5).
const FeatureAgent = "agent.integration"

// CoreAPIVersion is the agent-facing API version recorded at registration.
const CoreAPIVersion = "1.0"

// capabilityGrants maps a requested capability to the permissions Core may
// grant it, on the registering person's user scope. Requested capabilities
// are requests, not grants (API §5.2): unknown names and host-side
// capabilities (lifecycle.interception, execution.control) grant nothing,
// and the capability level is never raised by a request (R-19).
var capabilityGrants = map[string][]string{
	"resource.retrieval":  {"resource.list", "resource.read", "policy.view", "acknowledgment.view"},
	"resource.management": {"resource.create", "resource.revise"},
	"acknowledgment":      {"acknowledgment.view", "acknowledgment.record"},
}

func (s *Server) registerAgent() {
	for _, m := range []*Method{
		{Name: "agent.register", Feature: FeatureAgent, Timeout: TimeoutMutation, Fn: s.agentRegister},
		{Name: "agent.get_status", Feature: FeatureAgent, Timeout: TimeoutRetrieval, Fn: s.agentStatus},
		{Name: "agent.heartbeat", Feature: FeatureAgent, Timeout: TimeoutMutation, Fn: s.agentHeartbeat},
	} {
		m.SelfAuthorized = true
		s.Register(m)
	}
}

// bindAgent binds an unbound session to the registered agent instance named
// in a request envelope (API §5.4). The instance must exist, be active,
// belong to this machine, and belong to the person this connection
// authenticated as; its principal and that person must both be active.
// Anything else is refused and nothing is bound.
func (s *Server) bindAgent(ctx context.Context, sess *Session, id string) error {
	notRegistered := errs.New(errs.APIAgentNotRegistered, "The agent instance is not registered for this session.").
		WithDetails(map[string]any{"reason_code": authorization.ReasonAgentUnregistered})
	if s.deps.DB == nil || !ids.IsUUID(id) {
		return notRegistered
	}
	q := s.deps.DB.Read()
	a, err := q.GetAgentInstance(ctx, id)
	if err != nil {
		return err
	}
	if a == nil || a.MachineID != s.deps.MachineID || a.UserPrincipalID != sess.PrincipalID {
		return notRegistered
	}
	if a.Status != "active" {
		return errs.New(errs.APIAgentRevoked, "").WithDetails(map[string]any{"reason_code": authorization.ReasonAgentRevoked})
	}
	for _, pid := range []string{a.PrincipalID, a.UserPrincipalID} {
		p, err := q.GetPrincipal(ctx, pid)
		if err != nil {
			return err
		}
		if p == nil || p.Status != "active" {
			return errs.New(errs.APIAgentRevoked, "").WithDetails(map[string]any{"reason_code": authorization.ReasonPrincipalRevoked})
		}
	}
	sess.AgentInstanceID, sess.AgentPrincipalID = a.ID, a.PrincipalID
	return nil
}

type hostProfile struct {
	HostVersion     string   `json:"host_version"`
	SupportedEvents []string `json:"supported_events"`
}

type agentRegisterParams struct {
	AgentType             string       `json:"agent_type"`
	AgentName             string       `json:"agent_name"`
	AdapterVersion        string       `json:"adapter_version"`
	RequestedCapabilities []string     `json:"requested_capabilities"`
	HostProfile           *hostProfile `json:"host_profile"`
}

// AgentRegisterResult is the agent.register response (API §5.2).
type AgentRegisterResult struct {
	AgentInstanceID     string   `json:"agent_instance_id"`
	Status              string   `json:"status"`
	CapabilityLevel     int      `json:"capability_level"`
	GrantedCapabilities []string `json:"granted_capabilities"`
	CoreAPIVersion      string   `json:"core_api_version"`
}

func boundedText(field, v string, max int) error {
	if v == "" || len(v) > max {
		return invalidField(field)
	}
	return nil
}

// agentRegister registers an agent integration for the calling person. Only
// a direct person session holding agent.register may register; an agent
// cannot register agents, and connecting to the endpoint grants nothing.
// New registrations are always capability level 1 (advisory): a higher
// level is a person decision made out of band, never a request field.
func (s *Server) agentRegister(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p agentRegisterParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		n, v string
		max  int
	}{{"agent_type", p.AgentType, 128}, {"agent_name", p.AgentName, 256}, {"adapter_version", p.AdapterVersion, 64}} {
		if err := boundedText(f.n, f.v, f.max); err != nil {
			return nil, err
		}
	}
	if len(p.RequestedCapabilities) > 32 {
		return nil, invalidField("requested_capabilities")
	}
	for _, c := range p.RequestedCapabilities {
		if c == "" || len(c) > 128 {
			return nil, invalidField("requested_capabilities")
		}
	}
	hp := map[string]any{}
	if p.HostProfile != nil {
		if len(p.HostProfile.HostVersion) > 64 || len(p.HostProfile.SupportedEvents) > 64 {
			return nil, invalidField("host_profile")
		}
		ev := []string{}
		for _, e := range p.HostProfile.SupportedEvents {
			if e == "" || len(e) > 128 {
				return nil, invalidField("host_profile.supported_events")
			}
			ev = append(ev, e)
		}
		hp = map[string]any{"host_version": p.HostProfile.HostVersion, "supported_events": ev}
	}
	if sess.AgentInstanceID != "" {
		return nil, errs.New(errs.PermissionDenied, "An agent cannot register agents.").
			WithDetails(map[string]any{"reason_code": authorization.ReasonDelegationDenied})
	}
	return s.mutate(ctx, sess, req, func(tx *storage.Tx) (any, error) {
		human, err := s.userScope(ctx, tx.Q, sess, req, "agent.register")
		if err != nil {
			return nil, err
		}
		actor := sess.Subject(s.deps.MachineID)
		pid, inst := ids.New(), ids.New()
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: pid, Type: "agent", DisplayName: p.AgentName, Source: "local", Status: "active"}); err != nil {
			return nil, err
		}
		var perms []string
		var granted []string
		seen := map[string]bool{}
		for _, c := range p.RequestedCapabilities {
			ps, ok := capabilityGrants[c]
			if !ok || seen[c] {
				continue
			}
			seen[c] = true
			granted = append(granted, c)
			perms = append(perms, ps...)
		}
		if granted == nil {
			granted = []string{}
		}
		if err := tx.InsertAgentInstance(ctx, &storage.AgentInstance{ID: inst, PrincipalID: pid, UserPrincipalID: human, MachineID: s.deps.MachineID,
			AgentType: p.AgentType, AgentName: p.AgentName, AdapterVersion: p.AdapterVersion, CoreAPIVersion: CoreAPIVersion, CapabilityLevel: 1,
			Status: "active", Capabilities: granted, HostProfile: hp}); err != nil {
			return nil, err
		}
		given := map[string]bool{}
		for _, perm := range perms {
			if given[perm] {
				continue
			}
			given[perm] = true
			if _, err := s.deps.Authz.Grant(ctx, tx, actor, authorization.GrantSpec{PrincipalID: pid, Permission: perm,
				Scope: authorization.Scope{Type: authorization.ScopeUser, ID: human}}, req.RequestID); err != nil {
				return nil, err
			}
		}
		tt, corr := "agent_instance", req.RequestID
		if err := tx.AppendAudit(ctx, &storage.AuditEvent{ID: ids.New(), ActorPrincipalID: &actor.PrincipalID, MachineID: &actor.MachineID,
			EventType: "agent.registered", TargetType: &tt, TargetID: &inst, Result: "success", CorrelationID: &corr,
			Details: map[string]any{"agent_type": p.AgentType, "capability_level": 1, "granted_capabilities": granted}}); err != nil {
			return nil, err
		}
		return &AgentRegisterResult{AgentInstanceID: inst, Status: "active", CapabilityLevel: 1, GrantedCapabilities: granted, CoreAPIVersion: CoreAPIVersion}, nil
	})
}

// AgentStatusResult is the agent.get_status response (API §5.4).
type AgentStatusResult struct {
	AgentInstanceID     string   `json:"agent_instance_id"`
	Status              string   `json:"status"`
	CapabilityLevel     int      `json:"capability_level"`
	GrantedCapabilities []string `json:"granted_capabilities"`
	AgentType           string   `json:"agent_type"`
	AdapterVersion      string   `json:"adapter_version"`
	RegisteredAt        string   `json:"registered_at"`
	LastSeenAt          *string  `json:"last_seen_at"`
	CoreAPIVersion      string   `json:"core_api_version"`
}

// boundInstance returns the session's registered instance, re-reading its
// current state so a revocation takes effect on the next request.
func (s *Server) boundInstance(ctx context.Context, sess *Session, q storage.Q) (*storage.AgentInstance, error) {
	if sess.AgentInstanceID == "" {
		return nil, errs.New(errs.APIAgentNotRegistered, "This session is not bound to a registered agent instance. Name it in agent_instance_id.")
	}
	a, err := q.GetAgentInstance(ctx, sess.AgentInstanceID)
	if err != nil {
		return nil, err
	}
	if a == nil || a.PrincipalID != sess.AgentPrincipalID {
		return nil, errs.New(errs.APIAgentNotRegistered, "")
	}
	if a.Status != "active" {
		return nil, errs.New(errs.APIAgentRevoked, "")
	}
	return a, nil
}

func (s *Server) agentStatus(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p emptyParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	a, err := s.boundInstance(ctx, sess, s.deps.DB.Read())
	if err != nil {
		return nil, err
	}
	caps := a.Capabilities
	if caps == nil {
		caps = []string{}
	}
	return &AgentStatusResult{AgentInstanceID: a.ID, Status: a.Status, CapabilityLevel: a.CapabilityLevel, GrantedCapabilities: caps,
		AgentType: a.AgentType, AdapterVersion: a.AdapterVersion, RegisteredAt: a.RegisteredAt, LastSeenAt: a.LastSeenAt, CoreAPIVersion: a.CoreAPIVersion}, nil
}

// AgentHeartbeatResult is the agent.heartbeat response. change_sequence lets
// the agent notice that its caches may be stale without another call.
type AgentHeartbeatResult struct {
	AgentInstanceID  string `json:"agent_instance_id"`
	Status           string `json:"status"`
	ServerTime       string `json:"server_time"`
	ChangeSequence   int64  `json:"change_sequence"`
	PolicyGeneration int64  `json:"policy_generation"`
}

func (s *Server) agentHeartbeat(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p emptyParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	a, err := s.boundInstance(ctx, sess, s.deps.DB.Read())
	if err != nil {
		return nil, err
	}
	var out AgentHeartbeatResult
	err = s.deps.DB.WithTx(ctx, func(tx *storage.Tx) error {
		if err := tx.TouchAgentInstance(ctx, a.ID); err != nil {
			return err
		}
		seq, err := tx.Q.LatestChangeSequence(ctx)
		if err != nil {
			return err
		}
		_, pol, err := tx.Generations(ctx)
		if err != nil {
			return err
		}
		out = AgentHeartbeatResult{AgentInstanceID: a.ID, Status: a.Status, ServerTime: tx.NowText(), ChangeSequence: seq, PolicyGeneration: pol}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}
