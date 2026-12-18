// Package rules holds the matching language (MATCH §5): its field registry,
// static validation and deterministic text normalization. Evaluation (MATCH
// §6-9) is added in Phase 7 on top of the same definitions.
package rules

import (
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// NFC returns the NFC normalization of s (MATCH §5.6).
func NFC(s string) string { return norm.NFC.String(s) }

var folder = cases.Fold()

// Fold returns the locale-independent case fold of the NFKC form of s. It is
// used only for fields declared case-insensitive and for search terms.
func Fold(s string) string { return folder.String(norm.NFKC.String(s)) }

// stopWords are dropped from search/trigger terms (R-05). The list is fixed
// and versioned with the index; changing it requires an index rebuild.
var stopWords = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`a an and are as at be but by for from has have if in into is it its of on or
		that the their then there these this to was were will with`) {
		stopWords[w] = true
	}
}

// MaxTermLength bounds a single indexed term.
const MaxTermLength = 64

// Terms returns the deterministic, de-duplicated search terms (in order of
// first appearance) of the given texts: NFKC + case fold, split on anything that is
// not a letter or digit, stop words removed, conservative plural folding. No
// stemming beyond plural folding, no prefixes, no similarity (R-05).
func Terms(texts ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range texts {
		for _, w := range strings.FieldsFunc(Fold(t), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
			w = foldPlural(w)
			if w == "" || stopWords[w] || len(w) > MaxTermLength || seen[w] {
				continue
			}
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

// foldPlural applies conservative English plural folding to ASCII words only:
// "policies"->"policy", "boxes"->"box", "rules"->"rule". Words ending in
// "ss", "us" or "is" and words of three letters or fewer are kept.
func foldPlural(w string) string {
	for i := 0; i < len(w); i++ {
		if w[i] >= 0x80 {
			return w
		}
	}
	n := len(w)
	switch {
	case n <= 3:
		return w
	case strings.HasSuffix(w, "ies") && n > 4:
		return w[:n-3] + "y"
	case strings.HasSuffix(w, "sses"), strings.HasSuffix(w, "xes"), strings.HasSuffix(w, "zes"),
		strings.HasSuffix(w, "ches"), strings.HasSuffix(w, "shes"):
		return w[:n-2]
	case strings.HasSuffix(w, "ss"), strings.HasSuffix(w, "us"), strings.HasSuffix(w, "is"):
		return w
	case strings.HasSuffix(w, "s"):
		return w[:n-1]
	}
	return w
}
