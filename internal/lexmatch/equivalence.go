package lexmatch

import (
	"encoding/json"
	"sort"
	"strings"
)

// Relationship kinds of a configured equivalence.
const (
	RelExact              = "exact"
	RelAbbreviation       = "abbreviation"
	RelDirectSynonym      = "direct_synonym"
	RelSpellingVariant    = "spelling_variant"
	RelMorphologicalVar   = "morphological_variant"
	RelContextualSynonym  = "contextual_synonym"
	relPhraseTerms        = "phrase_terms"
	relDirectEquivalent   = "direct_equivalent"
	relContextualEquivale = "contextual_equivalent"
)

// rawEquivalence is one vocabulary entry as stored.
type rawEquivalence struct {
	Canonical    string          `json:"canonical_term"`
	Equivalent   string          `json:"equivalent_term"`
	Relationship string          `json:"relationship"`
	Context      json.RawMessage `json:"context"`
	Enabled      *bool           `json:"enabled"`
}

type equivEntry struct {
	canonical, alternate, relationship string
	contexts                           []string // normalized, sorted
}

// equivSet indexes entries by unordered normalized pair so a lookup is one map
// access. Entry order within a pair is preserved: the first usable one wins.
type equivSet struct {
	byPair   map[[2]string][]equivEntry
	partners map[string][]int // normalized term -> word counts of its counterparts
}

func pairKey(a, b string) [2]string {
	if a > b {
		a, b = b, a
	}
	return [2]string{a, b}
}

func newEquivSet() *equivSet {
	return &equivSet{byPair: map[[2]string][]equivEntry{}, partners: map[string][]int{}}
}

func (s *equivSet) add(canonical, alternate, relationship string, rawContext json.RawMessage) {
	c, a := NormalizePhrase(canonical), NormalizePhrase(alternate)
	if c == "" || a == "" {
		return
	}
	// Phrase windows also consider counterparts of any entry, enabled or not.
	s.partners[c] = append(s.partners[c], len(strings.Fields(a)))
	s.partners[a] = append(s.partners[a], len(strings.Fields(c)))
	if c == a {
		return // cannot relate two different phrases
	}
	e := equivEntry{canonical: c, alternate: a, relationship: relationship, contexts: entryContexts(rawContext)}
	s.byPair[pairKey(c, a)] = append(s.byPair[pairKey(c, a)], e)
}

// entryContexts reads a context given as a JSON list, a JSON-encoded list in a
// string, or a "|"-separated string.
func entryContexts(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return nil
		}
		var decoded []string
		if strings.HasPrefix(strings.TrimSpace(s), "[") && json.Unmarshal([]byte(s), &decoded) == nil {
			list = decoded
		} else {
			for _, p := range strings.Split(s, "|") {
				if strings.TrimSpace(p) != "" {
					list = append(list, strings.TrimSpace(p))
				}
			}
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, v := range list {
		if strings.TrimSpace(v) == "" {
			continue
		}
		n := NormalizePhrase(v)
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// lookup reports the configured relationship between two phrases.
func (s *equivSet) lookup(l, r string, queryCtx, ruleCtx map[string]bool) (string, string, bool) {
	for _, e := range s.byPair[pairKey(l, r)] {
		switch e.relationship {
		case RelContextualSynonym:
			if !anyIn(e.contexts, queryCtx) && !anyIn(e.contexts, ruleCtx) {
				continue
			}
		case RelAbbreviation, RelDirectSynonym, RelSpellingVariant, RelMorphologicalVar:
		default:
			continue
		}
		ctx := ""
		if len(e.contexts) > 0 {
			ctx = e.contexts[0]
		}
		return e.relationship, ctx, true
	}
	return "", "", false
}

func anyIn(list []string, set map[string]bool) bool {
	for _, v := range list {
		if set[v] {
			return true
		}
	}
	return false
}

var defaultEquivalences = loadEquivalences()

func loadEquivalences() *equivSet {
	var d struct {
		Equivalences []rawEquivalence `json:"equivalences"`
	}
	if err := json.Unmarshal(equivalentsJSON, &d); err != nil {
		panic("lexmatch: equivalence data is corrupt: " + err.Error())
	}
	s := newEquivSet()
	for _, e := range d.Equivalences {
		if e.Enabled != nil && !*e.Enabled {
			// Disabled entries never relate terms, but still widen phrase windows.
			c, a := NormalizePhrase(e.Canonical), NormalizePhrase(e.Equivalent)
			if c != "" && a != "" {
				s.partners[c] = append(s.partners[c], len(strings.Fields(a)))
				s.partners[a] = append(s.partners[a], len(strings.Fields(c)))
			}
			continue
		}
		s.add(e.Canonical, e.Equivalent, e.Relationship, e.Context)
	}
	return s
}

// relation reports an exact or configured relationship, checking the shared
// vocabulary first and then the rule-scoped candidates.
func relation(left, right string, sets []*equivSet, queryCtx, ruleCtx map[string]bool) (string, string, bool) {
	l, r := NormalizePhrase(left), NormalizePhrase(right)
	if l == r {
		return RelExact, "", true
	}
	for _, s := range sets {
		if rel, ctx, ok := s.lookup(l, r, queryCtx, ruleCtx); ok {
			return rel, ctx, true
		}
	}
	return "", "", false
}
