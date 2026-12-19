package evaluation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/rules"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// depEntry is one dependency in a resource's delivery closure.
type depEntry struct {
	k        *cand
	required bool
}

// walker resolves dependency graphs (MATCH §11.2) against local state only
// (no downloads, MATCH §11.5), memoized per revision, bounded in nodes and
// depth, with cycle detection.
type walker struct {
	e        *Engine
	ctx      context.Context
	q        storage.Q
	c        resources.Caller
	sel      *selection
	nodes    int
	state    map[string]int // 1 visiting, 2 done
	memoOK   map[string]bool
	memoCode map[string]string
	closure  map[string][]depEntry
	missing  map[string][]string // revision -> missing optional dependency IDs
	err      error
}

func (w *walker) key(k *cand, withOptional bool) string {
	return fmt.Sprintf("%s/%t", k.rev.ID, withOptional)
}

// visit returns whether every required dependency of k resolves, the failure
// code otherwise, and records k's delivery closure in post-order
// (dependencies before dependents).
func (w *walker) visit(k *cand, depth int, withOptional bool) (bool, string) {
	key := w.key(k, withOptional)
	switch w.state[key] {
	case 1:
		return false, ErrDependencyCycle
	case 2:
		return w.memoOK[key], w.memoCode[key]
	}
	if depth > w.e.Limits.MaxDependencyDepth {
		return false, ErrDependencyLimit
	}
	w.state[key] = 1
	ok, code := true, ""
	var closure []depEntry
	seen := map[string]bool{}
	add := func(d depEntry) {
		if !seen[d.k.res.ID] {
			seen[d.k.res.ID] = true
			closure = append(closure, d)
		}
	}
	resolved := w.e.res.Resolve(w.ctx, w.q, w.c, k.doc.Dependencies)
	for i, r := range resolved {
		dep := k.doc.Dependencies[i]
		if !dep.Required && !withOptional {
			continue
		}
		if w.nodes++; w.nodes > w.e.Limits.MaxDependencyNodes {
			ok, code = false, ErrDependencyLimit
			break
		}
		var dk *cand
		if r.Status == resources.StatusResolved && r.ResolvedRevisionID != nil {
			dk = w.loadAt(dep.ResourceID, *r.ResolvedRevisionID)
			if w.err != nil {
				return false, ""
			}
		}
		subOK, subCode := dk != nil && dk.problem == "", ""
		if subOK {
			subOK, subCode = w.visit(dk, depth+1, withOptional)
		}
		if !subOK {
			if dep.Required {
				ok = false
				if code == "" {
					code = subCode
				}
			} else {
				w.missing[k.rev.ID] = append(w.missing[k.rev.ID], dep.ResourceID)
			}
			continue
		}
		for _, sub := range w.closure[w.key(dk, withOptional)] {
			add(depEntry{k: sub.k, required: dep.Required && sub.required})
		}
		add(depEntry{k: dk, required: dep.Required})
	}
	if code == "" && !ok {
		code = ErrMandatoryDependency
	}
	w.state[key], w.memoOK[key], w.memoCode[key], w.closure[key] = 2, ok, code, closure
	return ok, code
}

// loadAt loads a resolved dependency at the resolved (possibly pinned)
// revision. Resolve has already authorized it for the caller.
func (w *walker) loadAt(id, revID string) *cand {
	if k := w.sel.byID[id]; k != nil && k.rev.ID == revID {
		return k
	}
	r, err := w.q.GetResource(w.ctx, id)
	if err != nil {
		w.err = err
		return nil
	}
	idx, err := w.q.GetIndex(w.ctx, id)
	if err != nil {
		w.err = err
		return nil
	}
	if r == nil || idx == nil {
		return nil
	}
	k, err := w.e.load(w.ctx, w.q, r, idx, revID)
	if err != nil {
		w.err = err
		return nil
	}
	return k
}

// resolveDependencies is Stage 7. A required dependency failure makes a
// mandatory rule undeliverable (incomplete) and removes a Tier 2 resource;
// a missing optional dependency is only reported (MATCH §11.4).
func (e *Engine) resolveDependencies(ctx context.Context, q storage.Q, c resources.Caller, req Request, sel *selection) error {
	w := &walker{e: e, ctx: ctx, q: q, c: c, sel: sel, state: map[string]int{}, memoOK: map[string]bool{}, memoCode: map[string]string{},
		closure: map[string][]depEntry{}, missing: map[string][]string{}}
	run := func(s *selected, tier int, withOptional bool) {
		ok, code := w.visit(s.k, 0, withOptional)
		if w.err != nil {
			return
		}
		for _, id := range w.missing[s.k.rev.ID] {
			sel.out.Omissions = append(sel.out.Omissions, Omission{ResourceID: id, Tier: tier, Reason: OmitOptionalDep, Related: []string{s.k.res.ID}})
		}
		if !ok {
			s.blocked = true
			if tier == 1 {
				sel.out.fail(rules.StatusMandatoryIncomplete, Error{Code: code, ResourceID: s.k.res.ID,
					Message: "a required dependency of a mandatory resource cannot be delivered"})
			} else {
				s.removed, s.related = OmitDependency, nil
			}
			return
		}
		for _, d := range w.closure[w.key(s.k, withOptional)] {
			s.deps = append(s.deps, d.k.res.ID)
			if sel.deps == nil {
				sel.deps = map[string]*depNode{}
			}
			n := sel.deps[d.k.res.ID]
			if n == nil {
				n = &depNode{k: d.k}
				sel.deps[d.k.res.ID] = n
				sel.depOrder = append(sel.depOrder, d.k.res.ID)
			}
			n.required = n.required || d.required
		}
	}
	// Mandatory rules always carry their dependency content (MATCH §8.2).
	for _, s := range sel.mandatory {
		if run(s, 1, true); w.err != nil {
			return w.err
		}
	}
	for _, s := range sel.conditional {
		if run(s, 2, req.IncludeDependencies); w.err != nil {
			return w.err
		}
	}
	return nil
}

type depNode struct {
	k        *cand
	required bool
}

// active lists selected resources not yet removed, mandatory first.
func (sel *selection) active() []*selected {
	var out []*selected
	for _, s := range append(append([]*selected{}, sel.mandatory...), sel.conditional...) {
		if s.removed == "" {
			out = append(out, s)
		}
	}
	return out
}

// applyConflicts is Stage 8 (MATCH §10): valid supersession first, then
// declared conflicts. Different authority: the higher prevails and the lower
// is withheld. Equal authority: unresolved, never decided by recency, length
// or priority. Untrusted-only conflicts withhold the untrusted content.
func (e *Engine) applyConflicts(sel *selection) {
	out := sel.out
	act := sel.active()
	byID := map[string]*selected{}
	for _, s := range act {
		byID[s.k.res.ID] = s
	}
	// Supersession: valid only at strictly higher authority, or at equal
	// authority with the same owner. A declaration alone never outranks a
	// higher-authority resource (MATCH §10.3).
	for _, s := range act {
		if s.removed != "" {
			continue
		}
		for _, tid := range s.k.prof.Supersedes {
			t := byID[tid]
			if t == nil || t == s || t.removed != "" {
				continue
			}
			rs, rt := authorityRank[s.k.authority], authorityRank[t.k.authority]
			if rs < rt || (rs == rt && s.k.res.OwnerPrincipalID == t.k.res.OwnerPrincipalID) {
				t.removed, t.related = OmitSuperseded, []string{s.k.res.ID}
				continue
			}
			out.Errors = append(out.Errors, Error{Code: ErrInvalidSupersession, ResourceID: s.k.res.ID,
				Message: "a supersession declaration was ignored: it cannot supersede " + tid + " at its authority or ownership"})
		}
	}
	// Declared conflicts among the remaining resources.
	groups := map[string][]*selected{}
	var groupNames []string
	type pair struct{ a, b *selected }
	var pairs []pair
	seenPair := map[string]bool{}
	for _, s := range sel.active() {
		if g := s.k.prof.ConflictGroup; g != "" {
			if groups[g] == nil {
				groupNames = append(groupNames, g)
			}
			groups[g] = append(groups[g], s)
		}
		for _, oid := range s.k.prof.ConflictsWith {
			o := byID[oid]
			if o == nil || o == s || o.removed != "" {
				continue
			}
			a, b := s, o
			if b.k.res.ID < a.k.res.ID {
				a, b = b, a
			}
			if k := a.k.res.ID + "|" + b.k.res.ID; !seenPair[k] {
				seenPair[k] = true
				pairs = append(pairs, pair{a, b})
			}
		}
	}
	sort.Strings(groupNames)
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].a.k.res.ID != pairs[j].a.k.res.ID {
			return pairs[i].a.k.res.ID < pairs[j].a.k.res.ID
		}
		return pairs[i].b.k.res.ID < pairs[j].b.k.res.ID
	})
	for _, g := range groupNames {
		if len(groups[g]) > 1 {
			e.resolveConflict(sel, "conflict_group", g, groups[g])
		}
	}
	for _, p := range pairs {
		if p.a.removed == "" && p.b.removed == "" {
			e.resolveConflict(sel, "conflicts_with", "", []*selected{p.a, p.b})
		}
	}
}

func (e *Engine) resolveConflict(sel *selection, typ, group string, members []*selected) {
	out := sel.out
	sort.Slice(members, func(i, j int) bool { return members[i].k.res.ID < members[j].k.res.ID })
	top := 99
	for _, m := range members {
		top = min(top, authorityRank[m.k.authority])
	}
	h := sha256.New()
	h.Write([]byte(typ + "|" + group))
	c := Conflict{Type: typ, Group: group, Resources: []ConflictMember{}, Prevailing: []string{}, ScopeSummary: map[string]string{}}
	var winners []*selected
	for _, m := range members {
		h.Write([]byte("|" + m.k.res.ID + "@" + m.k.rev.ID))
		c.Resources = append(c.Resources, ConflictMember{ResourceID: m.k.res.ID, RevisionID: m.k.rev.ID, Authority: m.k.authority, Tier: m.k.tier})
		c.ScopeSummary[m.k.res.ID] = m.k.res.Scope
		if authorityRank[m.k.authority] == top {
			winners = append(winners, m)
			c.Prevailing = append(c.Prevailing, m.k.res.ID)
		}
		if c.Authority == "" || authorityRank[m.k.authority] < authorityRank[c.Authority] {
			c.Authority = m.k.authority
		}
	}
	c.ConflictID = hex.EncodeToString(h.Sum(nil))[:32]
	for _, m := range members {
		if authorityRank[m.k.authority] > top {
			m.removed, m.related = OmitOverridden, append([]string{}, c.Prevailing...)
		}
	}
	switch {
	case len(winners) == 1:
		c.Resolution, c.NextAction = ResolvedByAuthority, "none"
	case c.Authority == AuthorityUntrusted:
		// No instruction is affected; untrusted content that conflicts with
		// itself is withheld rather than arbitrarily chosen.
		c.Resolution, c.NextAction, c.Prevailing = UntrustedDropped, "review_untrusted_content", []string{}
		for _, m := range winners {
			m.removed, m.related = OmitUntrustedConflict, nil
		}
	default:
		c.Resolution, c.NextAction, c.Prevailing = Unresolved, "resolve_by_revision_or_supersession", []string{}
		ids := make([]string, 0, len(winners))
		for _, m := range winners {
			m.conflict = append(m.conflict, c.ConflictID)
			ids = append(ids, m.k.res.ID)
		}
		out.fail(rules.StatusConflict, Error{Code: ErrUnresolvedConflict, Fields: ids,
			Message: "resources of equal authority explicitly conflict and no valid supersession resolves it"})
	}
	out.Conflicts = append(out.Conflicts, c)
}

// HasRequirementSource reports whether acknowledgment requirements can be
// determined at all (false in standalone installations before policy exists).
func (e *Engine) HasRequirementSource() bool { return e.Requirements != nil }

// Requirement returns one applicable requirement definition by ID.
func (e *Engine) Requirement(ctx context.Context, q storage.Q, sub authorization.Subject, human, id string) (*Requirement, error) {
	if e.Requirements == nil {
		return nil, nil
	}
	reqs, err := e.Requirements.Requirements(ctx, q, sub, human)
	if err != nil {
		return nil, err
	}
	for i := range reqs {
		if reqs[i].ID == id {
			return &reqs[i], nil
		}
	}
	return nil, nil
}

// RequirementStates evaluates every applicable requirement for a person from
// the append-only acknowledgment record, ordered by requirement ID.
func (e *Engine) RequirementStates(ctx context.Context, q storage.Q, sub authorization.Subject, human string) ([]RequirementState, error) {
	if e.Requirements == nil {
		return []RequirementState{}, nil
	}
	reqs, err := e.Requirements.Requirements(ctx, q, sub, human)
	if err != nil {
		return nil, err
	}
	sort.Slice(reqs, func(i, j int) bool { return reqs[i].ID < reqs[j].ID })
	now := e.clock.Now()
	out := make([]RequirementState, 0, len(reqs))
	for _, r := range reqs {
		acks, err := q.AcknowledgmentsOf(ctx, human, r.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, EvaluateAcknowledgment(r, acks, now))
	}
	return out, nil
}

// evaluateRequirements is Stage 9.
func (e *Engine) evaluateRequirements(ctx context.Context, q storage.Q, c resources.Caller, human string, capLevel int, sel *selection) error {
	// Organizational policy state first: an enrolled installation whose
	// policy is unknown or stale must not look unrestricted (R-20).
	if fs, ok := e.Requirements.(FreshnessSource); ok {
		f, err := fs.Freshness(ctx, q, e.clock.Now())
		switch {
		case errs.CodeOf(err) == errs.PolicyInvalid:
			sel.out.fail(rules.StatusBlocked, Error{Code: ErrPolicyUnavailable, Message: "no verified organizational policy is active; requirements cannot be determined"})
			return nil
		case err != nil:
			return err
		case f.Expired && f.Behavior == BehaviorDisableOrg:
			// Organization rules are off (stage 4c): no requirement applies,
			// and the result says so rather than looking unrestricted.
			sel.out.Errors = append(sel.out.Errors, Error{Code: ErrPolicyStale, Message: "organizational policy freshness has expired; organization rules are not applied until the next synchronization"})
			return nil
		case f.Expired && f.Behavior == "continue_with_restrictions":
			sel.out.Errors = append(sel.out.Errors, Error{Code: ErrPolicyStale, Message: "organizational policy freshness has expired; reconnect to synchronize"})
		case f.Expired:
			sel.out.fail(rules.StatusBlocked, Error{Code: ErrPolicyStale, Message: "organizational policy freshness has expired and the policy requires reconnection"})
		}
	}
	states, err := e.RequirementStates(ctx, q, c.Subject, human)
	if err != nil {
		return err
	}
	for _, st := range states {
		sel.out.Requirements = append(sel.out.Requirements, st)
		if st.Blocking {
			sel.out.BlockingRequirements = append(sel.out.BlockingRequirements, st)
		}
	}
	if len(sel.out.BlockingRequirements) > 0 {
		sel.out.fail(rules.StatusBlocked, Error{Code: ErrAcknowledgment, Message: "an acknowledgment is required before managed operations continue"})
		if capLevel < 2 {
			// MATCH §12.5: report the limitation, never claim enforcement.
			sel.out.Errors = append(sel.out.Errors, Error{Code: ErrEnforcementLimitation,
				Message: "this integration cannot block managed operations; the requirement is advisory here"})
		}
	}
	return nil
}

// degrading omission reasons make the result complete_with_optional_omissions.
var degrading = map[string]bool{OmitBudget: true, OmitResultLimit: true, OmitDependency: true, OmitOptionalDep: true,
	OmitCorrupt: true, OmitUnavailable: true, OmitInvalidDefinition: true}

// applyBudget is Stage 10 (MATCH §13). The mandatory set is measured first
// and is never reduced; Tier 2 gets what remains, in deterministic order,
// and stops at the first resource that does not fit.
func (e *Engine) applyBudget(req Request, sel *selection) {
	out := sel.out
	counted := map[string]bool{}
	size := func(k *cand) int64 {
		if counted[k.res.ID] {
			return 0
		}
		return k.rev.ContentSize
	}
	var mandatoryBytes int64
	n := 0
	for _, s := range sel.mandatory {
		if s.removed != "" || s.blocked {
			continue
		}
		n++
		mandatoryBytes += size(s.k)
		counted[s.k.res.ID] = true
		for _, id := range s.deps {
			mandatoryBytes += size(sel.deps[id].k)
			counted[id] = true
		}
	}
	out.Delivery.MandatoryBytes = mandatoryBytes
	overflow := n > e.Limits.MaxMandatory || (req.MaxContentBytes > 0 && mandatoryBytes > req.MaxContentBytes)
	if overflow {
		out.fail(rules.StatusMandatoryOverflow, Error{Code: ErrMandatoryOverflow,
			Message: fmt.Sprintf("the mandatory set needs %d bytes in %d resources and cannot be delivered within the declared capacity", mandatoryBytes, n)})
		if out.Delivery.CanBlock {
			// nothing more to report: the adapter blocks
		} else {
			out.Errors = append(out.Errors, Error{Code: ErrEnforcementLimitation,
				Message: "this integration cannot block managed operations; mandatory delivery cannot be guaranteed"})
		}
	}
	remaining := int64(-1)
	if req.MaxContentBytes > 0 {
		remaining = max(req.MaxContentBytes-mandatoryBytes, 0)
	}
	if overflow {
		remaining = 0
	}
	selectedCount, exhausted := 0, false
	for _, s := range sel.conditional {
		if s.removed != "" {
			continue
		}
		if selectedCount >= req.MaxResults {
			s.removed = OmitResultLimit
			continue
		}
		cost := size(s.k)
		if req.IncludeDependencies {
			for _, id := range s.deps {
				cost += size(sel.deps[id].k)
			}
		}
		if exhausted || (remaining >= 0 && cost > remaining) {
			s.removed, exhausted = OmitBudget, true
			continue
		}
		if remaining >= 0 {
			remaining -= cost
		}
		out.Delivery.OptionalBytes += cost
		counted[s.k.res.ID] = true
		if req.IncludeDependencies {
			for _, id := range s.deps {
				counted[id] = true
			}
		}
		selectedCount++
	}
	sel.overflow = overflow
}

// build is Stage 11.
func (e *Engine) build(req Request, sel *selection) {
	out := sel.out
	deliver := func(r *Ref, k *cand, ok bool) {
		switch {
		case !ok:
			r.DeliveryStatus = DeliveryUndelivered
		case req.IncludeContent:
			r.DeliveryStatus, r.Content = DeliveryIncluded, json.RawMessage(*k.rev.ContentJSON)
		}
	}
	mand := append([]*selected{}, sel.mandatory...)
	// Presentation order for the mandatory set (not a selection ranking):
	// authority, then declared priority, then resource ID.
	sort.SliceStable(mand, func(i, j int) bool {
		a, b := mand[i].k, mand[j].k
		if ra, rb := authorityRank[a.authority], authorityRank[b.authority]; ra != rb {
			return ra < rb
		}
		if a.prof.Priority != b.prof.Priority {
			return a.prof.Priority > b.prof.Priority
		}
		return a.res.ID < b.res.ID
	})
	roots := map[string][]string{} // dependency -> delivered roots
	for _, s := range mand {
		if s.removed != "" {
			out.Omissions = append(out.Omissions, Omission{ResourceID: s.k.res.ID, Tier: 1, Reason: s.removed, Related: s.related})
			continue
		}
		r := s.k.ref(s.reason)
		r.ConflictIDs = append(r.ConflictIDs, s.conflict...)
		ok := !s.blocked && !sel.overflow
		deliver(&r, s.k, ok)
		out.MandatoryResources = append(out.MandatoryResources, r)
		if ok {
			for _, id := range s.deps {
				roots[id] = append(roots[id], s.k.res.ID)
			}
		}
	}
	for _, s := range sel.conditional {
		if s.removed != "" {
			out.Omissions = append(out.Omissions, Omission{ResourceID: s.k.res.ID, Tier: 2, Reason: s.removed, Related: s.related})
			continue
		}
		r := s.k.ref(s.reason)
		r.ConflictIDs = append(r.ConflictIDs, s.conflict...)
		deliver(&r, s.k, true)
		out.ConditionalResources = append(out.ConditionalResources, r)
		if req.IncludeDependencies {
			for _, id := range s.deps {
				roots[id] = append(roots[id], s.k.res.ID)
			}
		}
	}
	delivered := map[string]bool{}
	for _, r := range out.MandatoryResources {
		delivered[r.ResourceID] = true
	}
	for _, r := range out.ConditionalResources {
		delivered[r.ResourceID] = true
	}
	for _, id := range sel.depOrder {
		if len(roots[id]) == 0 || delivered[id] {
			continue
		}
		n := sel.deps[id]
		d := DependencyRef{Ref: n.k.ref(ReasonDependency), Required: n.required, RequiredBy: dedupe(roots[id])}
		deliver(&d.Ref, n.k, true)
		out.Dependencies = append(out.Dependencies, d)
	}
	for _, o := range out.Omissions {
		if o.Tier == 2 && degrading[o.Reason] {
			out.Status = rules.Worse(out.Status, rules.StatusOptionalOmissions)
		}
	}
	sort.SliceStable(out.Omissions, func(i, j int) bool {
		a, b := out.Omissions[i], out.Omissions[j]
		if a.Tier != b.Tier {
			return a.Tier < b.Tier
		}
		if a.ResourceID != b.ResourceID {
			return a.ResourceID < b.ResourceID
		}
		return a.Reason < b.Reason
	})
	switch out.Status {
	case rules.StatusMandatoryIncomplete, rules.StatusMandatoryOverflow, rules.StatusFailed:
		out.MandatoryComplete = false
	default:
		out.MandatoryComplete = true
	}
}

func dedupe(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}
