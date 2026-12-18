package api

import (
	"context"
	"encoding/json"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/evaluation"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/rules"
)

// Retrieval feature identifiers (API §8.3, §8.4).
const (
	FeatureRetrieve      = "resource.retrieve"
	FeatureEvaluateRules = "resource.evaluate_rules"
)

func (s *Server) registerRetrieval() {
	for _, m := range []*Method{
		{Name: "resource.retrieve", Feature: FeatureRetrieve, Timeout: TimeoutRetrieval, Fn: s.resourceRetrieve},
		{Name: "resource.evaluate_rules", Feature: FeatureEvaluateRules, Timeout: TimeoutRetrieval, Fn: s.resourceEvaluateRules},
	} {
		m.SelfAuthorized = true
		s.Register(m)
	}
}

// evaluator returns the evaluation engine, bound lazily like svc.
func (s *Server) evaluator() *evaluation.Engine {
	s.evalOnce.Do(func() {
		s.eval = evaluation.New(s.deps.DB, s.svc(), s.deps.Authz)
		s.eval.Requirements = s.deps.Requirements
	})
	return s.eval
}

func invalidField(field string) error {
	return errs.New(errs.APIInvalidRequest, "The request parameters are invalid.").WithDetails(map[string]any{"field": field})
}

// matchContext decodes the caller-supplied matching context strictly.
func matchContext(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return map[string]any{}, nil
	}
	v, err := canonjson.Decode(raw, 0)
	if err != nil {
		return nil, invalidField("context")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, invalidField("context")
	}
	return m, nil
}

type retrieveLimits struct {
	MaximumResults      *int   `json:"maximum_results"`
	MaximumContentBytes *int64 `json:"maximum_content_bytes"`
}

type retrieveParams struct {
	Context             json.RawMessage `json:"context"`
	Query               string          `json:"query"`
	ResourceTypes       []string        `json:"resource_types"`
	Limits              *retrieveLimits `json:"limits"`
	IncludeDependencies *bool           `json:"include_dependencies"`
	IncludeContent      *bool           `json:"include_content"`
}

// RetrieveResult is the resource.retrieve response (API §8.3, R-17). The
// status is the API retrieval status; evaluation_status is the detailed
// evaluation status (MATCH §15).
type RetrieveResult struct {
	RetrievalID          string                        `json:"retrieval_id"`
	Status               string                        `json:"status"`
	EvaluationStatus     string                        `json:"evaluation_status"`
	MandatoryComplete    bool                          `json:"mandatory_complete"`
	MandatoryResources   []evaluation.Ref              `json:"mandatory_resources"`
	ConditionalResources []evaluation.Ref              `json:"conditional_resources"`
	Dependencies         []evaluation.DependencyRef    `json:"dependencies"`
	Omissions            []evaluation.Omission         `json:"omissions"`
	Conflicts            []evaluation.Conflict         `json:"conflicts"`
	Requirements         []evaluation.RequirementState `json:"requirements"`
	BlockingRequirements []evaluation.RequirementState `json:"blocking_requirements"`
	Errors               []evaluation.Error            `json:"errors"`
	Delivery             evaluation.Delivery           `json:"delivery"`
	MandatoryCount       int                           `json:"mandatory_resource_count"`
	OptionalCount        int                           `json:"optional_resource_count"`
	OmittedCount         int                           `json:"omitted_resource_count"`
	ChangeSequence       int64                         `json:"change_sequence"`
	PolicyGeneration     int64                         `json:"policy_generation"`
	MatchingLanguage     string                        `json:"matching_language_version"`
	ContextFields        []rules.KnownField            `json:"context_fields"`
}

func (s *Server) request(p retrieveParams) (evaluation.Request, error) {
	mc, err := matchContext(p.Context)
	if err != nil {
		return evaluation.Request{}, err
	}
	r := evaluation.Request{Context: mc, Query: p.Query, ResourceTypes: p.ResourceTypes, IncludeDependencies: p.IncludeDependencies != nil && *p.IncludeDependencies}
	if p.Limits != nil {
		if p.Limits.MaximumResults != nil {
			if *p.Limits.MaximumResults < 1 {
				return r, invalidField("limits.maximum_results")
			}
			r.MaxResults = *p.Limits.MaximumResults
		}
		if p.Limits.MaximumContentBytes != nil {
			if *p.Limits.MaximumContentBytes < 1 {
				return r, invalidField("limits.maximum_content_bytes")
			}
			r.MaxContentBytes = *p.Limits.MaximumContentBytes
		}
	}
	return r, nil
}

func (s *Server) resourceRetrieve(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p retrieveParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	er, err := s.request(p)
	if err != nil {
		return nil, err
	}
	er.IncludeContent = include(p.IncludeContent)
	r, err := s.evaluator().Evaluate(ctx, s.caller(sess, req), er)
	if err != nil {
		return nil, err
	}
	return &RetrieveResult{RetrievalID: r.EvaluationID, Status: rules.RetrieveStatus(r.Status), EvaluationStatus: r.Status,
		MandatoryComplete: r.MandatoryComplete, MandatoryResources: r.MandatoryResources, ConditionalResources: r.ConditionalResources,
		Dependencies: r.Dependencies, Omissions: r.Omissions, Conflicts: r.Conflicts, Requirements: r.Requirements,
		BlockingRequirements: r.BlockingRequirements, Errors: r.Errors, Delivery: r.Delivery,
		MandatoryCount: len(r.MandatoryResources), OptionalCount: len(r.ConditionalResources), OmittedCount: len(r.Omissions),
		ChangeSequence: r.ChangeSequence, PolicyGeneration: r.PolicyGeneration, MatchingLanguage: r.MatchLanguage, ContextFields: r.Context}, nil
}

type evaluateParams struct {
	Context     json.RawMessage `json:"context"`
	Query       string          `json:"query"`
	OperationID *string         `json:"operation_id"`
}

// EvaluateRulesResult is the resource.evaluate_rules response (API §8.4).
// An allow is an evaluation result, never proof of enforcement.
type EvaluateRulesResult struct {
	Decision              string                        `json:"decision"`
	Completeness          string                        `json:"completeness"`
	EvaluationStatus      string                        `json:"evaluation_status"`
	MatchedRules          []evaluation.Ref              `json:"matched_rules"`
	MandatoryRequirements []evaluation.RequirementState `json:"mandatory_requirements"`
	Conflicts             []evaluation.Conflict         `json:"conflicts"`
	Errors                []evaluation.Error            `json:"errors"`
	Enforcement           evaluation.Delivery           `json:"enforcement"`
	OperationID           *string                       `json:"operation_id"`
	PolicyGeneration      int64                         `json:"policy_generation"`
	ChangeSequence        int64                         `json:"change_sequence"`
	DecisionID            string                        `json:"decision_id"`
}

func (s *Server) resourceEvaluateRules(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p evaluateParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	if p.OperationID != nil && !ids.IsUUID(*p.OperationID) {
		return nil, invalidField("operation_id")
	}
	mc, err := matchContext(p.Context)
	if err != nil {
		return nil, err
	}
	r, err := s.evaluator().Evaluate(ctx, s.caller(sess, req), evaluation.Request{Context: mc, Query: p.Query, ResourceTypes: []string{"standing_rule"}})
	if err != nil {
		return nil, err
	}
	matched := []evaluation.Ref{}
	for _, x := range append(append([]evaluation.Ref{}, r.MandatoryResources...), r.ConditionalResources...) {
		if x.Type == "standing_rule" {
			matched = append(matched, x)
		}
	}
	return &EvaluateRulesResult{Decision: rules.Decision(r.Status, r.AckBlocked()), Completeness: rules.RetrieveStatus(r.Status),
		EvaluationStatus: r.Status, MatchedRules: matched, MandatoryRequirements: r.BlockingRequirements, Conflicts: r.Conflicts,
		Errors: r.Errors, Enforcement: r.Delivery, OperationID: p.OperationID, PolicyGeneration: r.PolicyGeneration,
		ChangeSequence: r.ChangeSequence, DecisionID: r.EvaluationID}, nil
}
