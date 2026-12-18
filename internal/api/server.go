// Package api implements the SCP 1.0 server: per-connection sessions,
// protocol negotiation, method dispatch, limits, timeouts and observability.
// Transport is provided by internal/ipc; business logic by lower layers.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/evaluation"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/ipc"
	"github.com/NMBR5sgit/Synlibra/internal/packages"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
	"github.com/NMBR5sgit/Synlibra/internal/transfers"
)

// Limits are the negotiated maxima advertised in system.hello (§3.3, §13).
type Limits struct {
	MaxRequestBytes  uint32
	MaxResponseBytes uint32
	MaxTransferBytes int64
	MaxConnections   int
	// IdleTimeout bounds how long a connection may wait between requests.
	IdleTimeout time.Duration
	// FrameTimeout bounds reading the body of a frame once it has started.
	FrameTimeout time.Duration
}

// DefaultLimits returns the spec defaults.
func DefaultLimits() Limits {
	return Limits{MaxRequestBytes: ipc.MaxRequestBytes, MaxResponseBytes: ipc.MaxResponseBytes,
		MaxTransferBytes: 256 << 20, MaxConnections: 64, IdleTimeout: 15 * time.Minute, FrameTimeout: 30 * time.Second}
}

// Deps are the services the API needs. Core (the composition root) fills them.
type Deps struct {
	DB          *storage.DB
	Blobs       *blobs.Store
	CoreVersion string
	InstanceID  string
	MachineID   string
	// Health returns the current integrity report (never nil).
	Health func() *storage.IntegrityReport
	// Authz is the single authoritative authorization engine (AUTHZ 21).
	Authz  *authorization.Engine
	Log    *slog.Logger
	Limits Limits
	// Advertised in system.capabilities; later phases fill these as the
	// corresponding features are implemented.
	ResourceTypes    []string
	MatchingVersions []string
	PackageFormats   []string
	// Signer is the local package signing key (nil: signing unavailable).
	Signer *packages.Signer
	// Requirements supplies acknowledgment requirements from verified
	// organizational policy (Phase 10). nil in standalone installations.
	Requirements evaluation.RequirementSource
}

// Session is per-connection state. Identity comes only from the transport.
type Session struct {
	ID             string
	Peer           ipc.Peer
	PrincipalID    string
	PrincipalType  string
	Negotiated     bool
	Version        string
	ClientName     string
	ClientVersion  string
	ClientFeatures []string
	// AgentInstanceID/AgentPrincipalID are set only when this session has
	// been bound to a registered agent instance by Core (agent registration,
	// Phase 9). A request naming any other agent instance is refused.
	AgentInstanceID  string
	AgentPrincipalID string
	closeAfter       bool
}

// Subject returns the authorization subject for this session. It is derived
// only from the transport identity and Core's session binding, never from
// request content (AUTHZ 4).
func (s *Session) Subject(machineID string) authorization.Subject {
	if s.AgentInstanceID != "" {
		return authorization.Subject{PrincipalID: s.AgentPrincipalID, AgentInstanceID: s.AgentInstanceID, MachineID: machineID}
	}
	return authorization.Subject{PrincipalID: s.PrincipalID, MachineID: machineID}
}

// HandlerFunc implements a method. The returned value is the `data` object.
type HandlerFunc func(ctx context.Context, s *Session, req *protocol.Request) (any, error)

// Method is a registered method.
type Method struct {
	Name string
	// Feature is the advertised feature identifier ("" = always present).
	Feature string
	Timeout time.Duration
	// PreHello methods may run before negotiation (only system.hello).
	PreHello bool
	// AllowedInRecovery methods still run in recovery_required state.
	AllowedInRecovery bool
	// Public methods need only an authenticated session (system.*).
	// Every other method must be SelfAuthorized: its handler calls the
	// authorization engine with the operation's real targets (inside the
	// mutation's transaction for writes). Register panics if neither is set,
	// so no method can be added without an authorization decision.
	Public         bool
	SelfAuthorized bool
	Fn             HandlerFunc
}

// Server serves SCP 1.0 over an ipc.Listener.
type Server struct {
	deps      Deps
	methods   map[string]*Method
	log       *slog.Logger
	resources *resources.Service
	resOnce   sync.Once
	transfers *transfers.Service
	xferOnce  sync.Once
	packages  *packages.Service
	pkgOnce   sync.Once
	eval      *evaluation.Engine
	evalOnce  sync.Once

	mu     sync.Mutex
	conns  map[*ipc.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
	active chan struct{}
}

// NewServer builds a server with the system methods registered.
func NewServer(d Deps) *Server {
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	if d.Limits.MaxRequestBytes == 0 {
		d.Limits = DefaultLimits()
	}
	s := &Server{deps: d, methods: map[string]*Method{}, log: d.Log, conns: map[*ipc.Conn]struct{}{},
		active: make(chan struct{}, d.Limits.MaxConnections)}
	s.registerSystem()
	s.registerPermission()
	s.registerResource()
	s.registerPackage()
	s.registerRetrieval()
	s.registerGovernance()
	s.registerAgent()
	return s
}

// Register adds a method; duplicate names panic (programming error).
func (s *Server) Register(m *Method) {
	if _, dup := s.methods[m.Name]; dup {
		panic("duplicate method " + m.Name)
	}
	if m.Public == m.SelfAuthorized {
		panic("method " + m.Name + " must be exactly one of Public or SelfAuthorized")
	}
	if m.Timeout == 0 {
		m.Timeout = 5 * time.Second
	}
	s.methods[m.Name] = m
}

// Features returns the advertised feature identifiers (sorted, deduplicated):
// only features that have at least one registered method.
func (s *Server) Features() []string {
	set := map[string]bool{}
	for _, m := range s.methods {
		if m.Feature != "" {
			set[m.Feature] = true
		}
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// Methods returns registered method names (sorted).
func (s *Server) Methods() []string {
	out := make([]string, 0, len(s.methods))
	for n := range s.methods {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Serve accepts connections until ctx is cancelled or the listener fails.
// On cancellation it stops accepting, lets in-flight requests finish (bounded
// by drain) and closes all connections.
func (s *Server) Serve(ctx context.Context, l ipc.Listener, drain time.Duration) error {
	errc := make(chan error, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				if errors.Is(err, ipc.ErrPeerRejected) {
					s.log.Warn("connection rejected", "reason", err.Error())
					continue
				}
				errc <- err
				return
			}
			select {
			case s.active <- struct{}{}:
			default:
				s.rejectBusy(c)
				continue
			}
			if !s.track(c) {
				c.Close()
				<-s.active
				continue
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { <-s.active }()
				defer s.untrack(c)
				s.handleConn(ctx, c)
			}()
		}
	}()
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	l.Close()
	s.shutdown(drain)
	return err
}

func (s *Server) track(c *ipc.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrack(c *ipc.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	c.Close()
}

// shutdown wakes connections blocked waiting for a request (read deadline in
// the past) so they exit; a connection mid-request finishes that request
// first. After drain, remaining connections are force-closed.
func (s *Server) shutdown(drain time.Duration) {
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		_ = c.SetReadDeadline(time.Now())
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(drain):
		s.mu.Lock()
		for c := range s.conns {
			c.Close()
		}
		s.mu.Unlock()
		<-done
	}
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) rejectBusy(c *ipc.Conn) {
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	s.writeResponse(c, protocol.Failure(nil, errs.New(errs.APIBusy, "Too many connections.")))
	c.Close()
	s.log.Warn("connection rejected", "reason", "max_connections")
}

func (s *Server) writeResponse(c net.Conn, r *protocol.Response) bool {
	b, err := json.Marshal(r)
	if err == nil && uint32(len(b)) > s.deps.Limits.MaxResponseBytes {
		r = protocol.Failure(r.RequestID, errs.New(errs.APIMessageTooLarge, "The response exceeds the maximum size; use the transfer API.").
			WithDetails(map[string]any{"maximum_response_bytes": s.deps.Limits.MaxResponseBytes}))
		b, err = json.Marshal(r)
	}
	if err != nil {
		b, _ = json.Marshal(protocol.Failure(r.RequestID, errs.New(errs.SystemInternal, "")))
	}
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return ipc.WriteFrame(c, b, s.deps.Limits.MaxResponseBytes) == nil
}

// authenticate maps the transport identity to an active principal. Only
// local_user and service principals may open API sessions directly.
func (s *Server) authenticate(ctx context.Context, p ipc.Peer) (*storage.Principal, error) {
	pr, err := s.deps.DB.Read().FindPrincipalByExternal(ctx, p.Namespace, p.UserID)
	if err != nil {
		return nil, err
	}
	if pr == nil || pr.Status != "active" || (pr.Type != "local_user" && pr.Type != "service") {
		return nil, errs.New(errs.APIAuthenticationFailed, "The connection identity is not authorized.")
	}
	return pr, nil
}

func (s *Server) handleConn(ctx context.Context, c *ipc.Conn) {
	sess := &Session{ID: ids.New(), Peer: c.Peer}
	pr, authErr := s.authenticate(ctx, c.Peer)
	if authErr == nil {
		sess.PrincipalID, sess.PrincipalType = pr.ID, pr.Type
	}
	lim := s.deps.Limits
	for {
		// Order matters: set the idle deadline first, then check closed.
		// shutdown sets closed and the past deadline under s.mu, so either we
		// observe closed here or shutdown's deadline overrides ours.
		_ = c.SetReadDeadline(time.Now().Add(lim.IdleTimeout))
		if s.isClosed() {
			return
		}
		frame, err := ipc.ReadFrameFunc(c, lim.MaxRequestBytes, func() { _ = c.SetReadDeadline(time.Now().Add(lim.FrameTimeout)) })
		if err != nil {
			switch {
			case errors.Is(err, io.EOF), errors.Is(err, ipc.ErrFrameTruncated):
				// Clean close or connection lost mid-frame: nothing to answer.
			case errors.Is(err, ipc.ErrFrameTooLarge):
				s.writeResponse(c, protocol.Failure(nil, errs.New(errs.APIMessageTooLarge, "The request exceeds the maximum size.").
					WithDetails(map[string]any{"maximum_request_bytes": lim.MaxRequestBytes})))
			case errors.Is(err, ipc.ErrFrameEmpty):
				s.writeResponse(c, protocol.Failure(nil, errs.New(errs.APIInvalidRequest, "Zero-length message.").
					WithDetails(map[string]any{"reason": "empty_frame"})))
			}
			return // the stream cannot be resynchronized after a framing error
		}
		resp := s.handleFrame(ctx, sess, frame, authErr)
		if !s.writeResponse(c, resp) || sess.closeAfter || authErr != nil {
			return
		}
	}
}

func (s *Server) handleFrame(ctx context.Context, sess *Session, frame []byte, authErr error) *protocol.Response {
	start := time.Now()
	req, rid, err := protocol.DecodeRequest(frame)
	method := ""
	if req != nil {
		method = req.Method
	}
	var resp *protocol.Response
	switch {
	case authErr != nil:
		resp = protocol.Failure(rid, authErr)
	case err != nil:
		resp = protocol.Failure(rid, err)
	default:
		resp = s.dispatch(ctx, sess, req)
	}
	code := "OK"
	if resp.Error != nil {
		code = resp.Error.Code
	}
	attrs := []any{"session_id", sess.ID, "method", method, "result_code", code,
		"duration_ms", time.Since(start).Milliseconds(), "principal_id", sess.PrincipalID}
	if rid != nil {
		attrs = append(attrs, "request_id", *rid)
	}
	if req != nil && req.AgentInstanceID != nil {
		attrs = append(attrs, "agent_instance_id", *req.AgentInstanceID)
	}
	s.log.Info("api request", attrs...)
	return resp
}

func (s *Server) dispatch(ctx context.Context, sess *Session, req *protocol.Request) *protocol.Response {
	rid := req.RequestID
	m, ok := s.methods[req.Method]
	if !ok {
		return protocol.Failure(&rid, errs.New(errs.APIMethodNotFound, "").WithDetails(map[string]any{"method": req.Method}))
	}
	if !sess.Negotiated && !m.PreHello {
		return protocol.Failure(&rid, errs.New(errs.APIHelloRequired, "system.hello must be called first."))
	}
	if sess.Negotiated && req.ProtocolVersion != sess.Version {
		return protocol.Failure(&rid, errs.New(errs.APIVersionUnsupported, "The request uses a protocol version other than the negotiated one.").
			WithDetails(map[string]any{"negotiated_version": sess.Version}))
	}
	if !m.AllowedInRecovery {
		if h := s.deps.Health(); h != nil && h.State == storage.HealthRecoveryRequired {
			return protocol.Failure(&rid, errs.New(errs.SystemRecoveryRequired, ""))
		}
	}
	if s.isClosed() {
		return protocol.Failure(&rid, errs.New(errs.SystemShuttingDown, "Core is shutting down."))
	}
	// Caller-supplied agent identity must match Core's session binding
	// (API 5.4, AUTHZ 17.1 "caller-supplied identity mismatch").
	if req.AgentInstanceID != nil && sess.AgentInstanceID == "" {
		if err := s.bindAgent(ctx, sess, *req.AgentInstanceID); err != nil {
			return protocol.Failure(&rid, err)
		}
	}
	if req.AgentInstanceID != nil && *req.AgentInstanceID != sess.AgentInstanceID {
		return protocol.Failure(&rid, errs.New(errs.APIAgentNotRegistered, "The agent instance is not registered for this session.").
			WithDetails(map[string]any{"reason_code": authorization.ReasonAgentUnregistered}))
	}
	if !m.Public && s.deps.Authz == nil {
		return protocol.Failure(&rid, errs.New(errs.PermissionDenied, "Authorization is unavailable.").
			WithDetails(map[string]any{"reason_code": authorization.ReasonStateUnavailable}))
	}
	// Requests are not cancelled by server shutdown: a mutation in progress
	// completes or rolls back atomically inside its own deadline.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.Timeout)
	defer cancel()
	data, err := s.safeCall(cctx, m, sess, req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errs.CodeOf(err) == errs.APITimeout {
			err = errs.New(errs.APITimeout, "The operation timed out. Query its state or retry with the same idempotency key.")
		}
		return protocol.Failure(&rid, err)
	}
	resp, err := protocol.Success(rid, data)
	if err != nil {
		return protocol.Failure(&rid, errs.Wrap(errs.SystemInternal, "", err))
	}
	return resp
}

// safeCall converts handler panics into CORE.SYSTEM.INTERNAL (never crash the
// process or leak a stack trace to the client).
func (s *Server) safeCall(ctx context.Context, m *Method, sess *Session, req *protocol.Request) (data any, err error) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("handler panic", "method", m.Name, "request_id", req.RequestID)
			data, err = nil, errs.New(errs.SystemInternal, "")
		}
	}()
	return m.Fn(ctx, sess, req)
}
