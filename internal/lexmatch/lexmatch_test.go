package lexmatch

import (
	"strings"
	"testing"
)

func match(query string, s Spec) []Provenance { return NewQuery(query).Match(&s, "") }

func TestNormalization(t *testing.T) {
	cases := map[string]string{
		"The Deploy POLICIES, now":      "the deploy policy \x1f now",
		"boxes and statuses":            "box and status",
		"We can't deploy; it won't run": "we cannot deploy \x1f it will not run",
		"The user leaves the system":    "the user leave the system",
		"Fall leaves":                   "fall leaf",
		"children, people, data":        "child \x1f person \x1f data",
		"class access news":             "class access news",
		"user's":                        "user s",
	}
	for in, want := range cases {
		if got := strings.Join(NormalizeTokens(in), " "); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
	if len(NormalizeTokens("")) != 0 || len(NormalizeTokens(" ,; ")) != 0 {
		t.Error("empty input must give no tokens")
	}
}

func TestTermsAndPlurals(t *testing.T) {
	s := Spec{TriggerTerms: []string{"deploy"}}
	for _, q := range []string{"please deploy", "Deploys", "DEPLOY now"} {
		if len(match(q, s)) != 1 {
			t.Errorf("%q should match", q)
		}
	}
	// No prefixes, substrings or similarity.
	for _, q := range []string{"redeploy", "deplo", "deployer", ""} {
		if len(match(q, s)) != 0 {
			t.Errorf("%q must not match", q)
		}
	}
	// Only configured relationships widen a term: the vocabulary lists
	// deployment as a morphological variant of deploy.
	if p := match("the deployment", s); len(p) != 1 || p[0].Relationship != RelMorphologicalVar {
		t.Errorf("configured variant: %+v", p)
	}
}

func TestNegationBlocksPositiveTerms(t *testing.T) {
	s := Spec{TriggerTerms: []string{"deploy"}}
	if len(match("do not deploy", s)) != 0 || len(match("never deploy it", s)) != 0 {
		t.Error("a negated mention must not trigger a positive term")
	}
	// A contrast word or clause end stops the negation.
	if len(match("not ready but deploy", s)) != 1 || len(match("no changes, deploy", s)) != 1 {
		t.Error("negation scope leaked")
	}
	// "not only" is not a negation.
	if len(match("not only deploy but test", s)) != 1 {
		t.Error("not only is not a negation")
	}
}

func TestPhrases(t *testing.T) {
	s := Spec{TriggerPhrases: []string{"deploy pipeline"}}
	if p := match("please fix the Deploy Pipelines now", s); len(p) != 1 || p[0].Path != "exact_phrase" {
		t.Fatalf("%+v", p)
	}
	for _, q := range []string{"deploy", "the pipeline deploy", "deploy the pipeline", "deploy. pipeline"} {
		if len(match(q, s)) != 0 {
			t.Errorf("%q must not match a phrase: adjacency and clause matter", q)
		}
	}
	// Negative phrases match their own wording; positive ones skip negations.
	if len(match("this is not authorized", Spec{TriggerPhrases: []string{"not authorized"}})) != 1 {
		t.Error("negative phrase")
	}
	if len(match("this is not authorized", Spec{TriggerTerms: []string{"authorized"}})) != 0 {
		t.Error("negated term collapsed to its positive term")
	}
	if len(match("without permission", Spec{TriggerPhrases: []string{"without permission"}})) != 1 {
		t.Error("without permission")
	}
}

func TestEquivalences(t *testing.T) {
	// Curated abbreviation, either direction.
	if p := match("update the app", Spec{TriggerTerms: []string{"application"}}); len(p) != 1 || p[0].Relationship != RelAbbreviation {
		t.Fatalf("abbreviation %+v", p)
	}
	if len(match("update the application", Spec{TriggerTerms: []string{"app"}})) != 1 {
		t.Error("abbreviation reverse")
	}
	if len(match("open the repo", Spec{TriggerTerms: []string{"repository"}})) != 1 {
		t.Error("repo")
	}
	// A contextual synonym needs its context in the query or the rule.
	spec := Spec{TriggerTerms: []string{"developer"}}
	if len(match("ask the dev", spec)) != 0 {
		t.Error("contextual synonym matched without context")
	}
	if len(match("ask the dev about the software", spec)) != 1 {
		t.Error("contextual synonym with query context")
	}
	spec.ContextDomains = []string{"software"}
	if len(match("ask the dev", spec)) != 1 {
		t.Error("contextual synonym with rule context")
	}
	// Rule-scoped candidates: direct substitutes; related_not_equivalent never.
	s := Spec{TriggerTerms: []string{"deploy"}, EquivalenceCandidates: []Candidate{{Term: "ship", Canonical: "deploy", Relationship: "direct_equivalent"}}}
	if len(match("ship it", s)) != 1 {
		t.Error("direct candidate")
	}
	s.EquivalenceCandidates[0].Relationship = "related_not_equivalent"
	if len(match("ship it", s)) != 0 {
		t.Error("related_not_equivalent substituted")
	}
}

func TestApplicabilityAndRequiredTerms(t *testing.T) {
	base := Spec{TriggerTerms: []string{"deploy"}}
	with := func(a Applicability) Spec { b := base; b.Applicability = &a; return b }
	if len(match("deploy to production", with(Applicability{AllOf: []string{"production"}}))) != 1 ||
		len(match("deploy to staging", with(Applicability{AllOf: []string{"production"}}))) != 0 {
		t.Error("all_of")
	}
	if len(match("deploy staging", with(Applicability{AnyOf: []string{"production", "staging"}}))) != 1 ||
		len(match("deploy dev", with(Applicability{AnyOf: []string{"production", "staging"}}))) != 0 {
		t.Error("any_of")
	}
	if len(match("deploy a hotfix", with(Applicability{Unless: []string{"hotfix"}}))) != 0 ||
		len(match("deploy a release", with(Applicability{Unless: []string{"hotfix"}}))) != 1 {
		t.Error("unless")
	}
	// A negated mention does not satisfy a positive all_of term.
	if len(match("deploy is not authorized", with(Applicability{AllOf: []string{"authorized"}}))) != 0 {
		t.Error("negated mention satisfied all_of")
	}
	r := base
	r.Context = &Context{RequiredTerms: []string{"production"}}
	if len(match("deploy to production", r)) != 1 || len(match("deploy to staging", r)) != 0 || len(match("deploy, not production", r)) != 0 {
		t.Error("required_terms")
	}
}

func TestFromTriggersAndMerge(t *testing.T) {
	s := FromTriggers([]string{"Deploy", "release policies"})
	if len(s.TriggerTerms) != 1 || len(s.TriggerPhrases) != 1 {
		t.Fatalf("%+v", s)
	}
	m := Merge(&Spec{TriggerTerms: []string{"x"}}, []string{"deploy pipeline"})
	if len(m.TriggerTerms) != 1 || len(m.TriggerPhrases) != 1 || Merge(nil, nil) != nil {
		t.Fatalf("%+v", m)
	}
}

func TestValidate(t *testing.T) {
	ok := Spec{TriggerTerms: []string{"deploy"}, TriggerPhrases: []string{"release train"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]Spec{
		"none":          {},
		"multi-word":    {TriggerTerms: []string{"deploy now"}},
		"stop only":     {TriggerTerms: []string{"the"}},
		"logic phrase":  {TriggerPhrases: []string{"and or"}},
		"blank":         {TriggerTerms: []string{"  "}},
		"foreign canon": {TriggerTerms: []string{"deploy"}, EquivalenceCandidates: []Candidate{{Term: "ship", Canonical: "launch", Relationship: "direct_equivalent"}}},
		"bad rel":       {TriggerTerms: []string{"deploy"}, EquivalenceCandidates: []Candidate{{Term: "ship", Canonical: "deploy", Relationship: "same"}}},
		"no ctx":        {TriggerTerms: []string{"deploy"}, EquivalenceCandidates: []Candidate{{Term: "ship", Canonical: "deploy", Relationship: "contextual_equivalent"}}},
		"too many":      {TriggerTerms: make([]string, MaxListItems+1)},
	}
	for name, s := range bad {
		if s.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDeterministicAndConcurrent(t *testing.T) {
	s := Spec{TriggerTerms: []string{"deploy", "release"}, TriggerPhrases: []string{"code freeze"}}
	want := match("deploy the release during the code freeze", s)
	if len(want) != 3 {
		t.Fatalf("%+v", want)
	}
	done := make(chan bool)
	for i := 0; i < 8; i++ {
		go func() {
			for j := 0; j < 50; j++ {
				got := match("deploy the release during the code freeze", s)
				if len(got) != len(want) {
					t.Error("nondeterministic or racy")
				}
			}
			done <- true
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}
