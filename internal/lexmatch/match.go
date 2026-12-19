package lexmatch

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Limits bound a spec (a hostile or careless document cannot make a match
// expensive).
const (
	MaxListItems = 64
	MaxItemRunes = 256
)

// Applicability narrows when a rule applies (all_of / any_of / unless).
type Applicability struct {
	AllOf  []string `json:"all_of,omitempty"`
	AnyOf  []string `json:"any_of,omitempty"`
	Unless []string `json:"unless,omitempty"`
}

// Context adds rule context: domains and applicability terms feed equivalence
// context; required_terms must appear (unnegated) for the rule to match at all.
type Context struct {
	Domains            []string `json:"domains,omitempty"`
	ApplicabilityTerms []string `json:"applicability_terms,omitempty"`
	RequiredTerms      []string `json:"required_terms,omitempty"`
}

// Candidate is a rule-scoped equivalence proposal. related_not_equivalent is
// kept for explanation only and never substitutes a term.
type Candidate struct {
	Term         string `json:"term"`
	Canonical    string `json:"canonical_term"`
	Relationship string `json:"relationship"`
	Context      string `json:"context,omitempty"`
}

// Spec is the explicit matching metadata of one resource.
type Spec struct {
	TriggerTerms          []string       `json:"trigger_terms,omitempty"`
	TriggerPhrases        []string       `json:"trigger_phrases,omitempty"`
	ContextDomains        []string       `json:"context_domains,omitempty"`
	Applicability         *Applicability `json:"applicability,omitempty"`
	Context               *Context       `json:"context,omitempty"`
	EquivalenceCandidates []Candidate    `json:"equivalence_candidates,omitempty"`
}

// Provenance explains one match path.
type Provenance struct {
	Path         string `json:"path"`
	Query        string `json:"query"`
	Trigger      string `json:"trigger"`
	Relationship string `json:"relationship"`
	Context      string `json:"context,omitempty"`
}

// FromTriggers converts plain trigger strings: a single normalized term is a
// trigger term, anything longer is a trigger phrase (phrases keep stop words and
// negations, so word order and adjacency matter).
func FromTriggers(triggers []string) Spec {
	var s Spec
	for _, t := range triggers {
		if len(NormalizeTokens(t)) == 1 {
			s.TriggerTerms = append(s.TriggerTerms, t)
		} else {
			s.TriggerPhrases = append(s.TriggerPhrases, t)
		}
	}
	return s
}

// Merge returns a spec holding the triggers of both.
func Merge(a *Spec, triggers []string) *Spec {
	t := FromTriggers(triggers)
	if a == nil {
		if len(triggers) == 0 {
			return nil
		}
		return &t
	}
	m := *a
	m.TriggerTerms = append(append([]string{}, a.TriggerTerms...), t.TriggerTerms...)
	m.TriggerPhrases = append(append([]string{}, a.TriggerPhrases...), t.TriggerPhrases...)
	return &m
}

// Query is a normalized query, prepared once and matched against many specs.
type Query struct {
	tokens   []string
	negated  map[int]bool
	ctx      map[string]bool
	positive []string // unnegated content terms, in order of appearance
}

// NewQuery prepares text for matching. An empty query matches nothing.
func NewQuery(text string) *Query {
	tokens := NormalizeTokens(text)
	q := &Query{tokens: tokens, negated: negatedPositions(tokens), ctx: contextFeatures(tokens)}
	seen := map[string]bool{}
	for i, t := range tokens {
		if t == boundary || stopWords[t] || logicWords[t] || q.negated[i] || seen[t] {
			continue
		}
		seen[t] = true
		q.positive = append(q.positive, t)
	}
	return q
}

// Empty reports whether the query has no tokens.
func (q *Query) Empty() bool { return len(q.tokens) == 0 }

func clean(list []string) []string {
	var out []string
	for _, s := range list {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Match returns every explainable match path of spec against the query, or nil
// when the rule does not apply. domain is extra rule context (for example the
// resource tags).
func (q *Query) Match(spec *Spec, domain string) []Provenance {
	if spec == nil || q.Empty() {
		return nil
	}
	sets := []*equivSet{defaultEquivalences}
	if cs := candidateSet(spec); cs != nil {
		sets = append(sets, cs)
	}
	ruleCtx := contextFeatures(NormalizeTokens(domain))
	for k := range contextFeatures(NormalizeTokens(strings.Join(clean(spec.ContextDomains), " "))) {
		ruleCtx[k] = true
	}
	if c := spec.Context; c != nil {
		for _, list := range [][]string{c.Domains, c.ApplicabilityTerms} {
			for _, t := range contentTokens(NormalizeTokens(strings.Join(clean(list), " "))) {
				ruleCtx[t] = true
			}
		}
		if req := clean(c.RequiredTerms); len(req) > 0 && !q.anyRequired(req) {
			return nil
		}
	}
	if a := spec.Applicability; a != nil {
		for _, t := range clean(a.AllOf) {
			if !q.termPresent(t, sets, ruleCtx) {
				return nil
			}
		}
		if any := clean(a.AnyOf); len(any) > 0 {
			found := false
			for _, t := range any {
				if q.termPresent(t, sets, ruleCtx) {
					found = true
					break
				}
			}
			if !found {
				return nil
			}
		}
		for _, t := range clean(a.Unless) {
			if q.termPresent(t, sets, ruleCtx) {
				return nil
			}
		}
	}
	var prov []Provenance
	for _, trig := range clean(spec.TriggerTerms) {
		tn := NormalizePhrase(trig)
		if tn == "" {
			continue
		}
		for _, qt := range q.positive {
			if kind, ctx, ok := relation(qt, tn, sets, q.ctx, ruleCtx); ok {
				path := "equivalence"
				if kind == RelExact {
					path = "exact_term"
				}
				prov = append(prov, Provenance{Path: path, Query: qt, Trigger: trig, Relationship: kind, Context: ctx})
				break
			}
		}
	}
	for _, phrase := range clean(spec.TriggerPhrases) {
		if p, ok := q.phraseMatch(phrase, sets, ruleCtx); ok {
			prov = append(prov, p)
		}
	}
	return dedupe(prov)
}

func (q *Query) anyRequired(terms []string) bool {
	for _, term := range terms {
		parts := strings.Fields(NormalizePhrase(term))
		if len(parts) == 0 {
			continue
		}
		for start := 0; start+len(parts) <= len(q.tokens); start++ {
			w := q.tokens[start : start+len(parts)]
			if equalTokens(w, parts) && !hasBoundary(w) && !q.anyNegated(start, start+len(parts)) {
				return true
			}
		}
	}
	return false
}

func (q *Query) anyNegated(from, to int) bool {
	for i := from; i < to; i++ {
		if q.negated[i] {
			return true
		}
	}
	return false
}

func equalTokens(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func hasBoundary(w []string) bool {
	for _, t := range w {
		if t == boundary {
			return true
		}
	}
	return false
}

// termPresent: a positive applicability term is not satisfied by a negated
// mention ("not authorized" does not satisfy all_of=["authorized"]); an
// explicitly negative term can still match its own wording.
func (q *Query) termPresent(term string, sets []*equivSet, ruleCtx map[string]bool) bool {
	tt := NormalizeTokens(term)
	if len(tt) == 0 {
		return false
	}
	negTerm := false
	for _, t := range tt {
		if negators[t] {
			negTerm = true
		}
	}
	for start := 0; start+len(tt) <= len(q.tokens); start++ {
		w := q.tokens[start : start+len(tt)]
		if hasBoundary(w) {
			continue
		}
		if !negTerm && q.anyNegated(start, start+len(w)) {
			continue
		}
		if equalTokens(w, tt) {
			return true
		}
		if _, _, ok := relation(strings.Join(w, " "), strings.Join(tt, " "), sets, q.ctx, ruleCtx); ok {
			return true
		}
		all := true
		for i := range w {
			if _, _, ok := relation(w[i], tt[i], sets, q.ctx, ruleCtx); !ok {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// phraseMatch keeps stop words and logic operators, so "without permission"
// and "not authorized" never collapse to their positive term.
func (q *Query) phraseMatch(phrase string, sets []*equivSet, ruleCtx map[string]bool) (Provenance, bool) {
	pn := NormalizePhrase(phrase)
	parts := strings.Fields(pn)
	if len(parts) == 0 {
		return Provenance{}, false
	}
	sizes := map[int]bool{len(parts): true}
	for _, s := range sets {
		for _, n := range s.partners[pn] {
			sizes[n] = true
		}
	}
	negPhrase := false
	for _, p := range parts {
		if negators[p] {
			negPhrase = true
		}
	}
	for size := 1; size <= len(q.tokens); size++ {
		if !sizes[size] {
			continue
		}
		for start := 0; start+size <= len(q.tokens); start++ {
			w := q.tokens[start : start+size]
			if hasBoundary(w) {
				continue
			}
			if !negPhrase && q.anyNegated(start, start+size) {
				continue
			}
			qp := strings.Join(w, " ")
			kind, ctx, ok := "", "", false
			switch {
			case equalTokens(w, parts):
				kind, ok = RelExact, true
			case size == len(parts) && allRelated(w, parts, sets, q.ctx, ruleCtx):
				kind, ok = relPhraseTerms, true
			default:
				kind, ctx, ok = relation(qp, pn, sets, q.ctx, ruleCtx)
			}
			if ok {
				path := "equivalent_phrase"
				if kind == RelExact {
					path = "exact_phrase"
				}
				return Provenance{Path: path, Query: qp, Trigger: phrase, Relationship: kind, Context: ctx}, true
			}
		}
	}
	return Provenance{}, false
}

func allRelated(w, parts []string, sets []*equivSet, qctx, rctx map[string]bool) bool {
	for i := range w {
		if _, _, ok := relation(w[i], parts[i], sets, qctx, rctx); !ok {
			return false
		}
	}
	return true
}

func dedupe(in []Provenance) []Provenance {
	seen := map[Provenance]bool{}
	var out []Provenance
	for _, p := range in {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// candidateSet builds the rule-scoped equivalences. Only direct and contextual
// candidates substitute; related_not_equivalent never does.
func candidateSet(spec *Spec) *equivSet {
	var s *equivSet
	for _, c := range spec.EquivalenceCandidates {
		var rel string
		switch c.Relationship {
		case relDirectEquivalent:
			rel = RelDirectSynonym
		case relContextualEquivale:
			rel = RelContextualSynonym
		default:
			continue
		}
		if s == nil {
			s = newEquivSet()
		}
		var raw json.RawMessage
		if strings.TrimSpace(c.Context) != "" {
			raw, _ = json.Marshal(c.Context)
		}
		s.add(c.Canonical, c.Term, rel, raw)
	}
	return s
}

// Validate checks a spec the way the source engine validates ingested
// metadata, so a rule that can never match, or matches on stop words alone, is
// rejected when written rather than silently never firing.
func (s *Spec) Validate() error {
	lists := map[string][]string{"trigger_terms": s.TriggerTerms, "trigger_phrases": s.TriggerPhrases, "context_domains": s.ContextDomains}
	if s.Applicability != nil {
		lists["applicability.all_of"], lists["applicability.any_of"], lists["applicability.unless"] = s.Applicability.AllOf, s.Applicability.AnyOf, s.Applicability.Unless
	}
	if s.Context != nil {
		lists["context.domains"], lists["context.applicability_terms"], lists["context.required_terms"] = s.Context.Domains, s.Context.ApplicabilityTerms, s.Context.RequiredTerms
	}
	for name, l := range lists {
		if len(l) > MaxListItems {
			return fmt.Errorf("%s has more than %d items", name, MaxListItems)
		}
		for i, v := range l {
			if strings.TrimSpace(v) == "" || len([]rune(v)) > MaxItemRunes {
				return fmt.Errorf("%s[%d] must be 1-%d characters", name, i, MaxItemRunes)
			}
		}
	}
	if len(clean(s.TriggerTerms)) == 0 && len(clean(s.TriggerPhrases)) == 0 {
		return fmt.Errorf("at least one explicit trigger term or phrase is required")
	}
	for _, t := range s.TriggerTerms {
		n := NormalizeTokens(t)
		if len(n) != 1 {
			return fmt.Errorf("trigger term %q must normalize to one term; use trigger_phrases for phrases", t)
		}
		if onlyStopOrLogic(n) {
			return fmt.Errorf("trigger term %q contains only stop words or logic operators", t)
		}
	}
	searchable := map[string]bool{}
	for _, t := range s.TriggerTerms {
		searchable[NormalizePhrase(t)] = true
	}
	for _, p := range s.TriggerPhrases {
		n := NormalizeTokens(p)
		if len(n) == 0 || onlyStopOrLogic(n) {
			return fmt.Errorf("trigger phrase %q contains only stop words or logic operators", p)
		}
		searchable[NormalizePhrase(p)] = true
	}
	if len(s.EquivalenceCandidates) > MaxListItems {
		return fmt.Errorf("equivalence_candidates has more than %d items", MaxListItems)
	}
	for i, c := range s.EquivalenceCandidates {
		switch {
		case strings.TrimSpace(c.Term) == "" || strings.TrimSpace(c.Canonical) == "" ||
			(c.Relationship != relDirectEquivalent && c.Relationship != relContextualEquivale && c.Relationship != "related_not_equivalent"):
			return fmt.Errorf("equivalence_candidates[%d] needs canonical_term, term and a supported relationship", i)
		case !searchable[NormalizePhrase(c.Canonical)]:
			return fmt.Errorf("equivalence_candidates[%d].canonical_term must identify a trigger term or phrase", i)
		case c.Relationship == relContextualEquivale && strings.TrimSpace(c.Context) == "":
			return fmt.Errorf("equivalence_candidates[%d] needs context for a contextual equivalent", i)
		}
	}
	return nil
}

func onlyStopOrLogic(tokens []string) bool {
	for _, t := range tokens {
		if !stopWords[t] && !logicWords[t] {
			return false
		}
	}
	return len(tokens) > 0
}
