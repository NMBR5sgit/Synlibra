// Package lexmatch is the deterministic text matcher for Tier 2 retrieval
// (R-27). It is a Go port of the Standing Rules Database matching engine
// (matching_engine.py): versioned normalization with conservative plural
// handling, contraction expansion and negation, a curated equivalence
// vocabulary, and explicit trigger terms, trigger phrases and applicability
// conditions. Every match carries the path that produced it, so a delivery can
// always be explained. It never uses prefixes, substrings or similarity.
package lexmatch

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Versions of the normalizer and its data, matching the source engine.
const (
	NormalizerVersion  = "2"
	StopWordsVersion   = "1"
	EquivalenceVersion = "1"
)

// boundary marks a clause end (punctuation) so phrases never span clauses.
const boundary = "\x1f"

var (
	wordRE       = regexp.MustCompile(`[\p{L}\p{N}]+`)
	boundaryRE   = regexp.MustCompile(`[,;.!?:\n]+|\x1f`)
	apostropheRE = regexp.MustCompile(`[\p{L}\p{N}_]+(?:'[\p{L}\p{N}_]+)+`)
)

var contractions = map[string]string{
	"can't": "cannot", "cannot": "cannot", "won't": "will not",
	"don't": "do not", "doesn't": "does not", "didn't": "did not",
	"isn't": "is not", "aren't": "are not", "wasn't": "was not",
	"weren't": "were not", "shouldn't": "should not", "wouldn't": "would not",
	"couldn't": "could not", "mustn't": "must not", "hasn't": "has not",
	"haven't": "have not", "hadn't": "had not", "needn't": "need not",
}

var irregularPlurals = map[string]string{
	"children": "child", "people": "person", "men": "man", "women": "woman",
	"mice": "mouse", "geese": "goose", "feet": "foot", "teeth": "tooth",
	"statuses": "status", "indices": "index", "matrices": "matrix",
	"analyses": "analysis", "theses": "thesis", "crises": "crisis",
	"criteria": "criterion", "bacteria": "bacterium", "data": "data",
	"movies": "movie", "cookies": "cookie", "pies": "pie", "ties": "tie",
	"lies": "lie", "dies": "die", "species": "species", "series": "series",
	"axes": "axis", "aliases": "alias", "biases": "bias", "atlases": "atlas",
	"canvases": "canvas", "lenses": "lens", "buses": "bus", "houses": "house",
	"cases": "case", "bases": "base", "courses": "course", "phrases": "phrase",
	"uses": "use", "gases": "gas", "leaves": "leaf", "lives": "life",
	"wolves": "wolf", "knives": "knife", "wives": "wife", "loaves": "loaf",
	"halves": "half", "calves": "calf", "selves": "self", "thieves": "thief",
	"scarves": "scarf", "shelves": "shelf",
}

var commonVerbSubjects = setOf("i", "you", "he", "she", "it", "we", "they", "agent", "user", "system",
	"application", "program", "process", "service", "client", "server", "machine")

var singularSTerms = setOf("news", "lens", "alias", "bias", "atlas", "canvas", "chaos", "always", "means")

var protectedEndings = []string{"ss", "us", "is", "ous", "ics", "ness", "itis"}

var negators = setOf("not", "no", "never", "without", "cannot")

var logicWords = setOf("if", "when", "unless", "except", "only", "must", "should", "can", "may",
	"not", "no", "never", "without", "cannot", "and", "or", "but")

var negationStops = setOf("but", "however", "although", "yet", "unless", "except")

func setOf(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

//go:embed data/stop_words.v1.json
var stopWordsJSON []byte

//go:embed data/term_equivalents.v1.json
var equivalentsJSON []byte

var stopWords = loadStopWords()

func loadStopWords() map[string]bool {
	var d struct {
		Words []string `json:"words"`
	}
	if err := json.Unmarshal(stopWordsJSON, &d); err != nil {
		panic("lexmatch: stop word data is corrupt: " + err.Error())
	}
	m := make(map[string]bool, len(d.Words))
	for _, w := range d.Words {
		m[fold(w)] = true
	}
	return m
}

// fold is NFKC plus the locale-independent case fold. A caser is not safe for
// concurrent use, so each call makes its own.
func fold(s string) string { return cases.Fold().String(norm.NFKC.String(s)) }

// normalizeToken applies conservative plural handling to one folded token.
func normalizeToken(token string) string {
	if v, ok := irregularPlurals[token]; ok {
		return v
	}
	if singularSTerms[token] {
		return token
	}
	n := utf8.RuneCountInString(token)
	if n <= 3 {
		return token
	}
	switch {
	case strings.HasSuffix(token, "ies") && n > 4:
		return token[:len(token)-3] + "y"
	case hasAnySuffix(token, "sses", "shes", "ches", "xes", "zes", "oes"):
		return token[:len(token)-2]
	case strings.HasSuffix(token, "s") && !hasAnySuffix(token, protectedEndings...):
		return token[:len(token)-1]
	}
	return token
}

func hasAnySuffix(s string, suffixes ...string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

// NormalizeTokens normalizes text and keeps a boundary token where a clause
// ends.
func NormalizeTokens(text string) []string {
	text = fold(text)
	text = strings.NewReplacer("’", "'", "‘", "'").Replace(text)
	text = apostropheRE.ReplaceAllStringFunc(text, func(w string) string {
		if e, ok := contractions[w]; ok {
			return e
		}
		return w
	})
	var tokens []string
	addWords := func(part string) {
		words := wordRE.FindAllString(part, -1)
		for i, w := range words {
			prev := ""
			if i > 0 {
				prev = words[i-1]
			}
			switch {
			case w == "leaves" && commonVerbSubjects[prev]:
				tokens = append(tokens, "leave")
			case w == "lives" && commonVerbSubjects[prev]:
				tokens = append(tokens, "live")
			default:
				tokens = append(tokens, normalizeToken(w))
			}
		}
	}
	addBoundary := func() {
		if len(tokens) > 0 && tokens[len(tokens)-1] != boundary {
			tokens = append(tokens, boundary)
		}
	}
	pos := 0
	for _, l := range boundaryRE.FindAllStringIndex(text, -1) {
		addWords(text[pos:l[0]])
		addBoundary()
		pos = l[1]
	}
	addWords(text[pos:])
	for len(tokens) > 0 && tokens[len(tokens)-1] == boundary {
		tokens = tokens[:len(tokens)-1]
	}
	return tokens
}

var (
	phraseMu    sync.Mutex
	phraseCache = map[string]string{}
)

// NormalizePhrase is the normalized token sequence joined by single spaces.
// Results are memoized: equivalence checks normalize the same terms often.
func NormalizePhrase(text string) string {
	phraseMu.Lock()
	if v, ok := phraseCache[text]; ok {
		phraseMu.Unlock()
		return v
	}
	phraseMu.Unlock()
	v := strings.Join(NormalizeTokens(text), " ")
	phraseMu.Lock()
	if len(phraseCache) > 50000 {
		phraseCache = map[string]string{}
	}
	phraseCache[text] = v
	phraseMu.Unlock()
	return v
}

// contentTokens drops clause boundaries and grammatical stop words.
func contentTokens(tokens []string) []string {
	var out []string
	for _, t := range tokens {
		if t != boundary && !stopWords[t] {
			out = append(out, t)
		}
	}
	return out
}

// contextFeatures are the content tokens plus every 2-4 token n-gram inside a
// clause.
func contextFeatures(tokens []string) map[string]bool {
	values := map[string]bool{}
	for _, t := range contentTokens(tokens) {
		values[t] = true
	}
	start := 0
	for end := 0; end <= len(tokens); end++ {
		if end < len(tokens) && tokens[end] != boundary {
			continue
		}
		seg := tokens[start:end]
		for size := 2; size <= min(4, len(seg)); size++ {
			for i := 0; i+size <= len(seg); i++ {
				values[strings.Join(seg[i:i+size], " ")] = true
			}
		}
		start = end + 1
	}
	return values
}

// negatedPositions marks tokens governed by a negator, up to the clause end or
// a contrast word. "not only" is not a negation.
func negatedPositions(tokens []string) map[int]bool {
	neg := map[int]bool{}
	for i, t := range tokens {
		if !negators[t] {
			continue
		}
		if t == "not" && i+1 < len(tokens) && tokens[i+1] == "only" {
			continue
		}
		for j := i + 1; j < len(tokens); j++ {
			if tokens[j] == boundary || negationStops[tokens[j]] {
				break
			}
			neg[j] = true
		}
	}
	return neg
}
