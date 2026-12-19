package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/policy"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Resource feature identifiers (API §8-9).
const (
	FeatureResourceRead      = "resource.read"
	FeatureResourceLifecycle = "resource.lifecycle"
)

func (s *Server) registerResource() {
	for _, m := range []*Method{
		{Name: "resource.get", Feature: FeatureResourceRead, Timeout: TimeoutRetrieval, Fn: s.resourceGet},
		{Name: "resource.get_revision", Feature: FeatureResourceRead, Timeout: TimeoutRetrieval, Fn: s.resourceGetRevision},
		{Name: "resource.list", Feature: FeatureResourceRead, Timeout: TimeoutRetrieval, Fn: s.resourceList},
		{Name: "resource.resolve_dependencies", Feature: FeatureResourceRead, Timeout: TimeoutRetrieval, Fn: s.resourceResolve},
		{Name: "resource.create", Feature: FeatureResourceLifecycle, Timeout: TimeoutMutation, Fn: s.resourceCreate},
		{Name: "resource.update", Feature: FeatureResourceLifecycle, Timeout: TimeoutMutation, Fn: s.resourceUpdate},
		{Name: "resource.set_state", Feature: FeatureResourceLifecycle, Timeout: TimeoutMutation, Fn: s.resourceSetState},
		{Name: "resource.trust_change", Feature: FeatureResourceLifecycle, Timeout: TimeoutMutation, Fn: s.resourceTrustChange},
	} {
		m.SelfAuthorized = true
		s.Register(m)
	}
}

// svc returns the resource service, bound to the authorization engine on
// first use (Deps are complete by the time requests are served).
func (s *Server) svc() *resources.Service {
	s.resOnce.Do(func() { s.resources = resources.NewService(s.deps.Authz, s.Features).WithQuota(policy.Source{}) })
	return s.resources
}

func (s *Server) caller(sess *Session, req *protocol.Request) resources.Caller {
	return resources.Caller{Subject: sess.Subject(s.deps.MachineID), CorrelationID: req.RequestID}
}

// document decodes an authored document strictly (duplicate keys, depth).
func document(raw json.RawMessage) (any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, errs.New(errs.APIInvalidRequest, "The request parameters are invalid.").WithDetails(map[string]any{"field": "document"})
	}
	return canonjson.Decode(raw, 0)
}

func optTree(raw json.RawMessage) (any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	return canonjson.Decode(raw, 0)
}

// mutate runs a mutation in one transaction. With an idempotency key the
// stored outcome is checked and recorded in the same transaction, so a
// retry after a lost response returns the original result and never
// repeats the change (API §17).
func (s *Server) mutate(ctx context.Context, sess *Session, req *protocol.Request, fn func(tx *storage.Tx) (any, error)) (any, error) {
	var hash string
	if req.IdempotencyKey != nil {
		c, err := canonjson.Canonicalize(req.Params)
		if err != nil {
			return nil, errs.New(errs.APIInvalidRequest, "The request parameters are invalid.")
		}
		h := sha256.Sum256(append([]byte(req.Method+"\x00"), c...))
		hash = hex.EncodeToString(h[:])
	}
	principal := sess.Subject(s.deps.MachineID).PrincipalID
	var out any
	err := s.deps.DB.WithTx(ctx, func(tx *storage.Tx) error {
		if req.IdempotencyKey != nil {
			rec, err := tx.GetIdempotency(ctx, principal, req.Method, *req.IdempotencyKey, tx.Now())
			if err != nil {
				return err
			}
			if rec != nil {
				if rec.RequestHash != hash {
					return errs.New(errs.APIIdempotencyConflict, "The idempotency key was used with a different request.")
				}
				out = json.RawMessage(rec.ResponseJSON)
				return nil
			}
		}
		data, err := fn(tx)
		if err != nil {
			return err
		}
		out = data
		if req.IdempotencyKey != nil {
			b, err := json.Marshal(data)
			if err != nil {
				return errs.Wrap(errs.SystemInternal, "", err)
			}
			return tx.PutIdempotency(ctx, principal, req.Method, *req.IdempotencyKey, hash, string(b))
		}
		return nil
	})
	var rj *resources.RejectedTransition
	if errors.As(err, &rj) {
		// The rejected change rolled back; record the rejection separately.
		if aerr := s.svc().AuditRejected(ctx, s.deps.DB, s.caller(sess, req), rj); aerr != nil {
			s.log.Error("audit of rejected transition failed", "request_id", req.RequestID)
		}
	}
	return out, err
}

type resourceCreateParams struct {
	Document      json.RawMessage `json:"document"`
	ExpectedScope string          `json:"expected_scope"`
	ChangeReason  string          `json:"change_reason"`
	Retrieval     json.RawMessage `json:"retrieval"`
	InitialState  string          `json:"initial_state"`
}

func (s *Server) resourceCreate(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p resourceCreateParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	doc, err := document(p.Document)
	if err != nil {
		return nil, err
	}
	ret, err := optTree(p.Retrieval)
	if err != nil {
		return nil, err
	}
	return s.mutate(ctx, sess, req, func(tx *storage.Tx) (any, error) {
		return s.svc().Create(ctx, tx, s.caller(sess, req), resources.CreateInput{Document: doc, ExpectedScope: p.ExpectedScope,
			ChangeReason: p.ChangeReason, Retrieval: ret, InitialState: p.InitialState})
	})
}

type resourceUpdateParams struct {
	ResourceID         string          `json:"resource_id"`
	ExpectedRevisionID string          `json:"expected_revision_id"`
	Document           json.RawMessage `json:"document"`
	Retrieval          json.RawMessage `json:"retrieval"`
	ChangeReason       string          `json:"change_reason"`
}

func (s *Server) resourceUpdate(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p resourceUpdateParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	doc, err := document(p.Document)
	if err != nil {
		return nil, err
	}
	ret, err := optTree(p.Retrieval)
	if err != nil {
		return nil, err
	}
	return s.mutate(ctx, sess, req, func(tx *storage.Tx) (any, error) {
		return s.svc().Update(ctx, tx, s.caller(sess, req), resources.UpdateInput{ResourceID: p.ResourceID,
			ExpectedRevisionID: p.ExpectedRevisionID, Document: doc, Retrieval: ret, ChangeReason: p.ChangeReason})
	})
}

type resourceSetStateParams struct {
	ResourceID         string `json:"resource_id"`
	ExpectedRevisionID string `json:"expected_revision_id"`
	NewState           string `json:"new_state"`
	Reason             string `json:"reason"`
}

func (s *Server) resourceSetState(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p resourceSetStateParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	return s.mutate(ctx, sess, req, func(tx *storage.Tx) (any, error) {
		return s.svc().SetState(ctx, tx, s.caller(sess, req), resources.SetStateInput{ResourceID: p.ResourceID,
			ExpectedRevisionID: p.ExpectedRevisionID, NewState: p.NewState, Reason: p.Reason})
	})
}

type resourceTrustChangeParams struct {
	ResourceID         string `json:"resource_id"`
	ExpectedRevisionID string `json:"expected_revision_id"`
	NewTrust           string `json:"new_trust"`
	Reason             string `json:"reason"`
}

func (s *Server) resourceTrustChange(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p resourceTrustChangeParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	return s.mutate(ctx, sess, req, func(tx *storage.Tx) (any, error) {
		return s.svc().TrustChange(ctx, tx, s.caller(sess, req), resources.TrustChangeInput{
			ResourceID: p.ResourceID, ExpectedRevisionID: p.ExpectedRevisionID,
			NewTrust: p.NewTrust, Reason: p.Reason})
	})
}

type resourceGetParams struct {
	ResourceID     string  `json:"resource_id"`
	RevisionID     *string `json:"revision_id"`
	IncludeContent *bool   `json:"include_content"`
}

func include(b *bool) bool { return b == nil || *b }

func (s *Server) resourceGet(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p resourceGetParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	return s.svc().Get(ctx, s.deps.DB.Read(), s.caller(sess, req), p.ResourceID, p.RevisionID, include(p.IncludeContent))
}

type resourceGetRevisionParams struct {
	ResourceID     string `json:"resource_id"`
	RevisionID     string `json:"revision_id"`
	IncludeContent *bool  `json:"include_content"`
}

func (s *Server) resourceGetRevision(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p resourceGetRevisionParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	return s.svc().GetRevision(ctx, s.deps.DB.Read(), s.caller(sess, req), p.ResourceID, p.RevisionID, include(p.IncludeContent))
}

type resourceListParams struct {
	Filters           *resources.ListFilters `json:"filters"`
	PageSize          *int                   `json:"page_size"`
	ContinuationToken *string                `json:"continuation_token"`
	Sort              string                 `json:"sort"`
}

func (s *Server) resourceList(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p resourceListParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	var f resources.ListFilters
	if p.Filters != nil {
		f = *p.Filters
	}
	size := resources.DefaultPageSize
	if p.PageSize != nil {
		if size = *p.PageSize; size < 1 {
			return nil, errs.New(errs.APIInvalidRequest, "The request parameters are invalid.").WithDetails(map[string]any{"field": "page_size"})
		}
	}
	return s.svc().List(ctx, s.deps.DB.Read(), s.caller(sess, req), f, size, p.ContinuationToken, p.Sort)
}

type resourceResolveParams struct {
	ResourceID string  `json:"resource_id"`
	RevisionID *string `json:"revision_id"`
}

func (s *Server) resourceResolve(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p resourceResolveParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	return s.svc().ResolveDependencies(ctx, s.deps.DB.Read(), s.caller(sess, req), p.ResourceID, p.RevisionID)
}
