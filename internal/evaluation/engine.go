package evaluation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/lexmatch"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/rules"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Engine evaluates requests against committed Core state.
type Engine struct {
	db     *storage.DB
	res    *resources.Service
	az     *authorization.Engine
	clock  clock.Clock
	Limits Limits
	// Requirements supplies acknowledgment requirements (nil = none, the
	// standalone case).
	Requirements RequirementSource
	// Organization reports verified organization identity and teams. nil
	// means: standalone when no organization is enrolled, otherwise unknown
	// (never guessed, MATCH §4.3).
	Organization func(ctx context.Context, q storage.Q) (known bool, orgID *string, teams []string, err error)
}

// New returns an engine with the default limits.
func New(db *storage.DB, res *resources.Service, az *authorization.Engine) *Engine {
	return &Engine{db: db, res: res, az: az, clock: db.Clock(), Limits: DefaultLimits}
}

func invalid(field, msg string) error {
	return errs.New(errs.APIInvalidRequest, msg).WithDetails(map[string]any{"parameter": field})
}

// Evaluate runs the evaluation pipeline (MATCH §14). The whole evaluation
// reads one consistent snapshot, so the reported change sequence is exactly
// the state evaluated and the next evaluation sees every committed change
// (MATCH §16.5). No result is cached: every call re-checks authorization,
// lifecycle, trust and integrity (MATCH §16.4). Request, authentication and
// storage failures are errors; everything else is an explicit Result status.
func (e *Engine) Evaluate(ctx context.Context, c resources.Caller, req Request) (*Result, error) {
	if err := e.checkRequest(&req); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Limits.Timeout)
	defer cancel()
	var out *Result
	err := e.db.ReadTx(ctx, func(q storage.Q) error {
		var err error
		out, err = e.evaluate(ctx, q, c, req)
		return err
	})
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			// A timeout is never permission to proceed (MATCH §17.6).
			return nil, errs.New(errs.APITimeout, "evaluation did not complete within the time limit")
		}
		return nil, err
	}
	e.record(ctx, c, out)
	return out, nil
}

func (e *Engine) checkRequest(req *Request) error {
	if req.Context == nil {
		req.Context = map[string]any{}
	}
	b, err := canonjson.Marshal(req.Context)
	if err != nil || len(b) > e.Limits.MaxContextBytes {
		return invalid("context", "context exceeds the size limit")
	}
	if len([]rune(req.Query)) > e.Limits.MaxQueryLength {
		return invalid("query", "query exceeds the length limit")
	}
	if req.MaxResults < 0 || req.MaxResults > e.Limits.MaxResults {
		return invalid("max_results", "max_results is out of range")
	}
	if req.MaxResults == 0 {
		req.MaxResults = e.Limits.DefaultResults
	}
	if req.MaxContentBytes < 0 {
		return invalid("max_content_bytes", "max_content_bytes must not be negative")
	}
	known := map[string]bool{}
	for _, t := range resources.Types() {
		known[t] = true
	}
	for _, t := range req.ResourceTypes {
		if !known[t] {
			return invalid("resource_types", "unknown resource type")
		}
	}
	return nil
}

// cand is a loaded candidate resource.
type cand struct {
	res       *storage.Resource
	idx       *storage.IndexEntry
	rev       *storage.Revision
	prof      resources.Profile
	doc       *resources.Document
	authority string
	tier      int
	problem   string // "" or an Omit* reason
	eval      rules.Evaluation
	// mandated: an organization mandate makes it Tier 1 unconditionally.
	mandated bool
}

func (k *cand) ref(reason string) Ref {
	r := Ref{ResourceID: k.res.ID, RevisionID: k.rev.ID, Type: k.res.Type, Name: k.idx.Name, Tier: k.tier, Authority: k.authority,
		TrustLevel: k.res.TrustLevel, Scope: k.res.Scope, LifecycleState: k.res.LifecycleState, Priority: k.prof.Priority,
		Presentation: presentation(k), Reason: reason, MatchedFields: nonNil(k.eval.MatchedFields), ContentSHA256: k.rev.ContentHash,
		ContentSize: k.rev.ContentSize, Dependencies: []string{}, ConflictIDs: []string{}, DeliveryStatus: DeliveryReference}
	for _, d := range k.doc.Dependencies {
		if d.Required {
			r.Dependencies = append(r.Dependencies, d.ResourceID)
		}
	}
	sort.Strings(r.Dependencies)
	return r
}

// presentation: facts are information, never instructions (MATCH §2.6);
// untrusted content is information only (MATCH §7.5, §10.4).
func presentation(k *cand) string {
	if k.authority == AuthorityUntrusted {
		return PresentInformation
	}
	switch k.res.Type {
	case "standing_rule", "skill", "workflow":
		return PresentInstruction
	}
	return PresentInformation
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// load reads a candidate's current revision and verifies it: content digest,
// stored profile, document and validity period. Problems are recorded, not
// skipped, so Tier 1 can report them.
func (e *Engine) load(ctx context.Context, q storage.Q, r *storage.Resource, idx *storage.IndexEntry, revID string) (*cand, error) {
	k := &cand{res: r, idx: idx, authority: AuthorityOf(r.TrustLevel), tier: idx.Tier}
	// Tier 1 needs local trust or higher; the index already enforces it,
	// this re-checks the current trust (content can never self-elevate).
	if k.tier == 1 && authorityRank[k.authority] > authorityRank[AuthorityLocalUser] {
		k.tier = 2
	}
	if revID == "" {
		k.problem = OmitUnavailable
		k.rev = &storage.Revision{ID: idx.RevisionID}
		k.doc = &resources.Document{}
		return k, nil
	}
	rev, err := q.GetRevision(ctx, revID)
	if err != nil {
		return nil, err
	}
	if rev == nil || rev.ResourceID != r.ID {
		k.problem = OmitCorrupt
		k.rev = &storage.Revision{ID: revID}
		k.doc = &resources.Document{}
		return k, nil
	}
	k.rev, k.doc = rev, &resources.Document{}
	if rev.ContentJSON == nil {
		k.problem = OmitCorrupt
		return k, nil
	}
	sum := sha256.Sum256([]byte(*rev.ContentJSON))
	if hex.EncodeToString(sum[:]) != rev.ContentHash {
		k.problem = OmitCorrupt
		return k, nil
	}
	dec := json.NewDecoder(strings.NewReader(rev.RetrievalJSON))
	dec.UseNumber()
	if err := dec.Decode(&k.prof); err != nil {
		k.problem = OmitCorrupt
		return k, nil
	}
	d, err := e.res.Validator().ParseStored(*rev.ContentJSON)
	if err != nil {
		k.problem = OmitCorrupt
		return k, nil
	}
	k.doc = d
	if k.prof.Matching != nil {
		if err := rules.ValidateMatch(k.prof.Matching, "$.matching"); err != nil {
			k.problem = OmitInvalidDefinition
			return k, nil
		}
	}
	if ok, valid := e.withinValidity(d); !valid {
		k.problem = OmitInvalidDefinition
	} else if !ok {
		k.problem = OmitExpired
	}
	return k, nil
}

// withinValidity checks a fact's validity period against trusted Core time
// (MATCH §7.6). An unreadable time is invalid, never "always valid".
func (e *Engine) withinValidity(d *resources.Document) (ok, valid bool) {
	p, _ := d.Tree["payload"].(map[string]any)
	f, _ := p["fact"].(map[string]any)
	v, _ := f["validity"].(map[string]any)
	if v == nil {
		return true, true
	}
	now := e.clock.Now()
	if s, ok := v["effective_from"].(string); ok {
		t, err := clock.ParseStrict(s)
		if err != nil {
			return false, false
		}
		if now.Before(t) {
			return false, true
		}
	}
	if s, ok := v["effective_until"].(string); ok {
		t, err := clock.ParseStrict(s)
		if err != nil {
			return false, false
		}
		if !now.Before(t) {
			return false, true
		}
	}
	return true, true
}

// usable: lifecycle states eligible for normal retrieval (MATCH §7.4).
// Deprecated resources remain usable, as for dependencies (R-15).
func usable(state string) bool { return state == "active" || state == "deprecated" }

func (e *Engine) evaluate(ctx context.Context, q storage.Q, c resources.Caller, req Request) (*Result, error) {
	// Stages 1-2: authenticate and authorize discovery in the caller's scope.
	scope, err := e.res.HumanScope(ctx, q, c)
	if err != nil {
		return nil, err
	}
	if _, err := e.az.Require(ctx, q, c.Subject, authorization.Request{Permission: "resource.list", Scope: scope, CorrelationID: c.CorrelationID}); err != nil {
		return nil, err
	}
	human := scope.ID
	out := &Result{EvaluationID: ids.New(), ResultVersion: rules.EvaluationResultVersion, Status: rules.StatusComplete,
		PrincipalID: c.Subject.PrincipalID, MachineID: c.Subject.MachineID, MatchLanguage: rules.MatchVersion,
		EvaluatedAt: clock.Format(e.clock.Now()), MandatoryResources: []Ref{}, ConditionalResources: []Ref{}, Omissions: []Omission{},
		Conflicts: []Conflict{}, BlockingRequirements: []RequirementState{}, Requirements: []RequirementState{}, Dependencies: []DependencyRef{},
		Errors: []Error{}}
	if c.Subject.AgentInstanceID != "" {
		a := c.Subject.AgentInstanceID
		out.AgentInstanceID = &a
	}
	// Stage 3: context.
	v := rules.Verified{PrincipalID: c.Subject.PrincipalID, MachineID: c.Subject.MachineID}
	capLevel := 1
	if c.Subject.AgentInstanceID != "" {
		ai, err := q.GetAgentInstance(ctx, c.Subject.AgentInstanceID)
		if err != nil {
			return nil, err
		}
		if ai == nil {
			return nil, errs.New(errs.APIAgentNotRegistered, "")
		}
		v.Agent, v.AgentApplication, v.AgentCapabilities, capLevel = true, ai.AgentType, ai.Capabilities, ai.CapabilityLevel
	}
	if err := e.organization(ctx, q, &v); err != nil {
		return nil, err
	}
	mctx, err := rules.BuildContext(req.Context, v)
	if err != nil {
		var ce *rules.ContextError
		if errors.As(err, &ce) {
			return nil, invalid("context."+ce.Field, ce.Reason)
		}
		return nil, err
	}
	explicit := mctx.Strings("explicit_resource_ids")
	for _, id := range explicit {
		if !resources.IsUUIDv7(id) {
			return nil, invalid("context.explicit_resource_ids", "explicit resource IDs must be UUIDv7")
		}
	}
	out.Context = mctx.Known()
	out.Delivery = Delivery{Unit: BudgetUnit, Method: BudgetMethod, ContentIncluded: req.IncludeContent, EnforcementCapability: capability(capLevel),
		CanBlock: capLevel >= 2}
	if req.MaxContentBytes > 0 {
		b := req.MaxContentBytes
		out.Delivery.Budget = &b
	}

	// Stage 3b: the organization kill switch (R-27). Nothing but the lockdown
	// rule is delivered, whatever else would have matched.
	if ls, ok := e.Requirements.(LockdownSource); ok {
		text, lerr := ls.Lockdown(ctx, q)
		if lerr != nil {
			return nil, lerr
		}
		if text != "" {
			out.fail(rules.StatusBlocked, Error{Code: ErrLockdown, Message: text})
			return out, nil
		}
	}
	// Stage 4: authoritative state.
	if out.ChangeSequence, err = q.LatestChangeSequence(ctx); err != nil {
		return nil, err
	}
	if _, out.PolicyGeneration, err = q.Generations(ctx); err != nil {
		return nil, err
	}
	all, err := q.ListCandidates(ctx, storage.ListFilter{LifecycleStates: []string{"active", "deprecated", "quarantined"}, Limit: e.Limits.MaxCandidates + 1})
	if err != nil {
		return nil, err
	}
	if len(all) > e.Limits.MaxCandidates {
		out.fail(rules.StatusFailed, Error{Code: ErrCandidateLimit, Message: "candidate resources exceed the evaluation limit"})
		return out, nil
	}
	// Authorization filters candidates silently (MATCH §7.3); the order is
	// fixed by resource ID for determinism.
	sort.Slice(all, func(i, j int) bool { return all[i].Resource.ID < all[j].Resource.ID })
	var cands []*cand
	byID := map[string]*cand{}
	for _, cd := range all {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !e.res.Readable(ctx, q, c, cd.Resource.ID) {
			continue
		}
		rev := ""
		if cd.Resource.CurrentRevisionID != nil {
			rev = *cd.Resource.CurrentRevisionID
		}
		k, err := e.load(ctx, q, cd.Resource, cd.Index, rev)
		if err != nil {
			return nil, err
		}
		if !usable(k.res.LifecycleState) && k.problem == "" {
			k.problem = OmitUnavailable
		}
		cands = append(cands, k)
		byID[k.res.ID] = k
	}

	sel := &selection{out: out, byID: byID, explicit: map[string]bool{}, restricted: map[string]bool{}}
	// Stage 4b: organizational resource policy (R-22). Organization rules
	// override local settings: restrictions withhold local content, mandates
	// make organization content Tier 1. An undeterminable policy contributes
	// nothing here and blocks the evaluation at stage 9.
	pol, err := e.orgPolicy(ctx, q, human)
	if err != nil {
		return nil, err
	}
	// Stage 4c: an expired policy whose signed behavior is
	// disable_organization_rules switches organization rules off (R-27).
	if e.orgRulesOff(ctx, q) {
		pol = nil
		kept := cands[:0:0]
		for _, k := range cands {
			if !orgAuthority(k.authority) {
				kept = append(kept, k)
				continue
			}
			delete(byID, k.res.ID)
			out.Omissions = append(out.Omissions, Omission{ResourceID: k.res.ID, Tier: k.tier, Reason: OmitOrgExpired})
		}
		cands = kept
	}
	cands = e.applyRestrictions(pol, cands, sel)
	e.applyMandates(pol, sel)
	// Stage 5: every applicable Tier 1 rule, no ranking (MATCH §8.1).
	e.selectMandatory(cands, mctx, sel)
	// Stage 6: Tier 2.
	e.selectConditional(ctx, q, c, cands, mctx, req, explicit, sel)
	// Stage 7: dependencies.
	if err := e.resolveDependencies(ctx, q, c, req, sel); err != nil {
		return nil, err
	}
	// Stage 8: supersession, authority and declared conflicts.
	e.applyConflicts(sel)
	// Stage 9: acknowledgments and capability.
	if err := e.evaluateRequirements(ctx, q, c, human, capLevel, sel); err != nil {
		return nil, err
	}
	// Stage 10: delivery completeness and the optional budget.
	e.applyBudget(req, sel)
	// Stage 11: result.
	e.build(req, sel)
	return out, nil
}

func capability(level int) string {
	switch {
	case level >= 3:
		return CapExecution
	case level == 2:
		return CapLifecycle
	}
	return CapAdvisory
}

func (e *Engine) organization(ctx context.Context, q storage.Q, v *rules.Verified) error {
	if e.Organization != nil {
		known, org, teams, err := e.Organization(ctx, q)
		if err != nil {
			return err
		}
		v.OrganizationKnown, v.OrganizationID, v.TeamIDs = known, org, teams
		return nil
	}
	ps, err := q.GetPolicyState(ctx)
	if err != nil {
		return err
	}
	if ps == nil || ps.OrganizationID == nil {
		v.OrganizationKnown = true // standalone: verified to have no organization
	}
	return nil
}

func (r *Result) fail(status string, e Error) {
	r.Status = rules.Worse(r.Status, status)
	r.Errors = append(r.Errors, e)
}

// selection is the working state between pipeline stages.
type selection struct {
	out         *Result
	byID        map[string]*cand
	mandatory   []*selected
	conditional []*selected
	explicit    map[string]bool
	restricted  map[string]bool
	deps        map[string]*depNode
	depOrder    []string
	overflow    bool
}

type selected struct {
	k        *cand
	reason   string
	removed  string // omission reason once removed by a later stage
	related  []string
	unknowns []string
	conflict []string
	deps     []string // transitive dependency IDs to deliver with it
	blocked  bool     // a required dependency failed
}

func (e *Engine) selectMandatory(cands []*cand, mctx *rules.Context, sel *selection) {
	out := sel.out
	for _, k := range cands {
		if k.tier != 1 {
			continue
		}
		out.MandatoryEvaluated++
		reason := ReasonUnconditional
		if k.mandated {
			reason = ReasonOrgMandate
		} else if k.problem != OmitCorrupt && k.problem != OmitInvalidDefinition && k.prof.Matching != nil && !rules.IsUnconditional(k.prof.Matching) {
			ev, ok := rules.Evaluate(k.prof.Matching, mctx)
			if !ok {
				k.problem = OmitInvalidDefinition
			}
			k.eval = ev
			switch ev.Result {
			case rules.False:
				continue // evaluated, not applicable
			case rules.True:
				reason = ReasonMatched
			case rules.Unknown:
				if !ok {
					break
				}
				// MATCH §6.4: the declared conservative behavior decides; a
				// mandatory rule is never silently excluded.
				switch k.prof.UnknownContext {
				case "apply":
					reason = ReasonUnknownApplied
				case "require_clarification":
					out.fail(rules.StatusMandatoryIncomplete, Error{Code: ErrClarification, ResourceID: k.res.ID, Fields: ev.UnknownFields,
						Message: "a mandatory rule needs these context fields to decide whether it applies"})
					continue
				case "fail":
					out.fail(rules.StatusFailed, Error{Code: ErrUnknownFailure, ResourceID: k.res.ID, Fields: ev.UnknownFields,
						Message: "a mandatory rule fails evaluation when its context is unknown"})
					continue
				default:
					out.fail(rules.StatusMandatoryIncomplete, Error{Code: ErrMandatoryUnknown, ResourceID: k.res.ID, Fields: ev.UnknownFields,
						Message: "a mandatory rule's applicability is unknown and it declares no safe behavior"})
					continue
				}
			}
		}
		switch k.problem {
		case "":
		case OmitExpired:
			continue // outside its validity period: not in effect
		case OmitInvalidDefinition:
			out.fail(rules.StatusFailed, Error{Code: ErrMandatoryInvalid, ResourceID: k.res.ID, Message: "a mandatory resource has an invalid definition"})
			continue
		case OmitCorrupt:
			out.fail(rules.StatusMandatoryIncomplete, Error{Code: ErrMandatoryCorrupt, ResourceID: k.res.ID, Message: "a mandatory resource failed its integrity check"})
			continue
		default:
			out.fail(rules.StatusMandatoryIncomplete, Error{Code: ErrMandatoryUnavailable, ResourceID: k.res.ID, Message: "a mandatory resource is unavailable"})
			continue
		}
		sel.mandatory = append(sel.mandatory, &selected{k: k, reason: reason})
	}
}

// selectConditional evaluates Tier 2 (MATCH §9).
func (e *Engine) selectConditional(ctx context.Context, q storage.Q, c resources.Caller, cands []*cand, mctx *rules.Context, req Request,
	explicit []string, sel *selection) {
	out := sel.out
	excluded := map[string]bool{}
	for _, x := range mctx.Strings("exclusions") {
		excluded[x] = true
	}
	types := map[string]bool{}
	for _, t := range req.ResourceTypes {
		types[t] = true
	}
	lexQuery := lexmatch.NewQuery(req.Query)
	for _, id := range explicit {
		sel.explicit[id] = true
		k := sel.byID[id]
		if k == nil && sel.restricted[id] {
			continue // already reported by the restriction stage
		}
		if k == nil {
			// Not readable or not present: indistinguishable (MATCH §7.3).
			out.Omissions = append(out.Omissions, Omission{ResourceID: id, Tier: 2, Reason: OmitUnavailable})
			continue
		}
		if k.tier == 1 {
			continue // already evaluated as mandatory
		}
		if k.problem != "" {
			out.Omissions = append(out.Omissions, Omission{ResourceID: id, Tier: 2, Reason: k.problem})
			continue
		}
		if excludedBy(out, excluded, k) {
			out.Omissions = append(out.Omissions, Omission{ResourceID: id, Tier: 2, Reason: OmitExcluded})
			continue
		}
		sel.conditional = append(sel.conditional, &selected{k: k, reason: ReasonExplicitRequest})
	}
	for _, k := range cands {
		// A type filter narrows local content only: matched organization
		// content is delivered whatever the caller asked for (R-22).
		if k.tier != 2 || sel.explicit[k.res.ID] || (len(types) > 0 && !types[k.res.Type] && !orgAuthority(k.authority)) {
			continue
		}
		reason := ""
		if k.prof.Matching != nil {
			if k.problem == OmitInvalidDefinition {
				continue
			}
			ev, _ := rules.Evaluate(k.prof.Matching, mctx)
			k.eval = ev
			switch ev.Result {
			case rules.True:
				reason = ReasonMatched
			case rules.Unknown:
				// Not selected; reported so the integration can supply the
				// missing context and evaluate again (MATCH §6.4).
				if k.problem == "" {
					out.Omissions = append(out.Omissions, Omission{ResourceID: k.res.ID, Tier: 2, Reason: OmitUnknownContext, UnknownFields: ev.UnknownFields})
				}
				continue
			default:
				continue
			}
		} else if triggered(lexQuery, k) {
			reason = ReasonTrigger
		} else {
			continue
		}
		if k.problem != "" {
			out.Omissions = append(out.Omissions, Omission{ResourceID: k.res.ID, Tier: 2, Reason: k.problem})
			continue
		}
		if excludedBy(out, excluded, k) {
			out.Omissions = append(out.Omissions, Omission{ResourceID: k.res.ID, Tier: 2, Reason: OmitExcluded})
			continue
		}
		sel.conditional = append(sel.conditional, &selected{k: k, reason: reason})
	}
	sortConditional(sel.conditional, explicit)
}

// triggered applies the lexical engine (R-27, the Standing Rules Database
// matcher): normalized terms and phrases, negation-aware, with only configured
// equivalences; never prefixes or similarity. A resource with no triggers and
// no lexical metadata is never selected by query text.
func triggered(q *lexmatch.Query, k *cand) bool {
	spec := lexmatch.Merge(k.prof.Lexical, k.prof.Triggers)
	if spec == nil {
		return false
	}
	return len(q.Match(spec, strings.Join(k.doc.Tags, " "))) > 0
}

// sortConditional applies the documented deterministic order (MATCH §9.2):
// explicit requests in request order, then exact project, task-category,
// framework/language and file-type/environment matches, then declared
// priority (higher first), then resource ID. There is no numeric score.
func sortConditional(s []*selected, explicit []string) {
	pos := map[string]int{}
	for i, id := range explicit {
		pos[id] = i + 1
	}
	key := func(x *selected) [5]bool {
		m := map[string]bool{}
		for _, f := range x.k.eval.MatchedFields {
			m[f] = true
		}
		return [5]bool{x.reason == ReasonExplicitRequest, m["project_id"] || m["project_tags"], m["task_categories"],
			m["frameworks"] || m["language"], m["file_types"] || m["environment_tags"]}
	}
	sort.SliceStable(s, func(i, j int) bool {
		a, b := s[i], s[j]
		if pa, pb := pos[a.k.res.ID], pos[b.k.res.ID]; pa != pb {
			if pa == 0 || pb == 0 {
				return pb == 0
			}
			return pa < pb
		}
		ka, kb := key(a), key(b)
		for n := range ka {
			if ka[n] != kb[n] {
				return ka[n]
			}
		}
		if a.k.prof.Priority != b.k.prof.Priority {
			return a.k.prof.Priority > b.k.prof.Priority
		}
		return a.k.res.ID < b.k.res.ID
	})
}

// record writes the security-relevant evaluation event (MATCH §19) in its own
// transaction after the snapshot is released. Complete evaluations are not
// audited (no prompt or context values are ever recorded). If a required
// event cannot be written, the result fails: an unrecorded mandatory failure
// is not acceptable.
func (e *Engine) record(ctx context.Context, c resources.Caller, out *Result) {
	if out.Status == rules.StatusComplete || out.Status == rules.StatusOptionalOmissions {
		return
	}
	idSet := map[string]bool{}
	codes := map[string]bool{}
	for _, x := range out.Errors {
		if x.ResourceID != "" {
			idSet[x.ResourceID] = true
		}
		codes[x.Code] = true
	}
	for _, x := range out.Conflicts {
		for _, m := range x.Resources {
			idSet[m.ResourceID] = true
		}
	}
	idList, codeList := sortedKeys(idSet), sortedKeys(codes)
	if len(idList) > 50 {
		idList = idList[:50]
	}
	reason := out.Status
	target := "evaluation"
	details := map[string]any{"evaluation_id": out.EvaluationID, "status": out.Status, "policy_generation": out.PolicyGeneration,
		"change_sequence": out.ChangeSequence, "resource_ids": idList, "reason_codes": codeList}
	actx := context.WithoutCancel(ctx)
	err := e.db.WithTx(actx, func(tx *storage.Tx) error {
		return tx.AppendAudit(actx, &storage.AuditEvent{ID: ids.New(), ActorPrincipalID: &c.Subject.PrincipalID, MachineID: &c.Subject.MachineID,
			AgentInstanceID: out.AgentInstanceID, EventType: "evaluation." + out.Status, TargetType: &target, TargetID: &out.EvaluationID,
			Result: "informational", ReasonCode: &reason, CorrelationID: optional(c.CorrelationID), Details: details})
	})
	if err != nil {
		out.fail(rules.StatusFailed, Error{Code: ErrAuditUnavailable, Message: "the evaluation event could not be recorded"})
	}
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// excludedBy applies caller exclusions. Organization and Core content can
// never be excluded; an attempt is reported and overridden (R-22).
func excludedBy(out *Result, excluded map[string]bool, k *cand) bool {
	if !excluded[k.res.ID] && !excluded[k.res.Type] {
		return false
	}
	if orgAuthority(k.authority) {
		out.Errors = append(out.Errors, Error{Code: ErrOrgOverride, ResourceID: k.res.ID,
			Message: "an exclusion was ignored: organization content cannot be excluded"})
		return false
	}
	return true
}

// orgRulesOff reports whether organization rules are switched off right now:
// freshness has expired and the active bundle's signed behavior is
// disable_organization_rules. An unreadable or missing policy is never "off":
// it blocks at stage 9 instead.
func (e *Engine) orgRulesOff(ctx context.Context, q storage.Q) bool {
	fs, ok := e.Requirements.(FreshnessSource)
	if !ok {
		return false
	}
	f, err := fs.Freshness(ctx, q, e.clock.Now())
	return err == nil && f.Expired && f.Behavior == BehaviorDisableOrg
}

func (e *Engine) orgPolicy(ctx context.Context, q storage.Q, human string) (*OrgPolicy, error) {
	src, ok := e.Requirements.(OrgPolicySource)
	if !ok {
		return nil, nil
	}
	p, err := src.OrgPolicy(ctx, q, human)
	if errs.CodeOf(err) == errs.PolicyInvalid {
		return nil, nil // reported as policy_unavailable at stage 9
	}
	return p, err
}

// applyRestrictions withholds every candidate an organization restriction
// names, at any tier: a restriction overrides a local Tier 1 rule too.
func (e *Engine) applyRestrictions(pol *OrgPolicy, cands []*cand, sel *selection) []*cand {
	if pol == nil || len(pol.Restrictions) == 0 {
		return cands
	}
	kept := cands[:0:0]
	for _, k := range cands {
		hit := false
		for _, r := range pol.Restrictions {
			hit = hit || r.restricts(k)
		}
		if !hit {
			kept = append(kept, k)
			continue
		}
		delete(sel.byID, k.res.ID)
		sel.restricted[k.res.ID] = true
		sel.out.Omissions = append(sel.out.Omissions, Omission{ResourceID: k.res.ID, Tier: k.tier, Reason: OmitRestricted})
	}
	return kept
}

// applyMandates makes every organization-mandated resource Tier 1. A mandate
// that cannot be honored (absent, unreadable, not organization content, the
// wrong revision, or content that differs from the declared digest) makes
// the mandatory set incomplete; it is never silently skipped.
func (e *Engine) applyMandates(pol *OrgPolicy, sel *selection) {
	if pol == nil {
		return
	}
	out := sel.out
	for _, m := range pol.Mandates {
		k := sel.byID[m.ResourceID]
		switch {
		case k == nil:
			out.MandatoryEvaluated++
			out.fail(rules.StatusMandatoryIncomplete, Error{Code: ErrMandatoryUnavailable, ResourceID: m.ResourceID,
				Message: "an organization-mandated resource is not available on this machine"})
			continue
		case !orgAuthority(k.authority):
			out.MandatoryEvaluated++
			out.fail(rules.StatusMandatoryIncomplete, Error{Code: ErrMandatoryInvalid, ResourceID: m.ResourceID,
				Message: "the resource the organization mandates is not organization content on this machine"})
			continue
		}
		if k.problem == "" && m.RevisionID != nil && k.rev.ID != *m.RevisionID {
			k.problem = OmitUnavailable
		}
		if h, ok := pol.PayloadHashes[k.res.ID]; ok && k.problem == "" && k.rev.ContentHash != h {
			k.problem = OmitCorrupt
		}
		k.tier, k.mandated = 1, true
	}
}
