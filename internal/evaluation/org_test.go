package evaluation

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/rules"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// orgSource is a fixed organizational policy (R-22).
type orgSource struct{ pol *OrgPolicy }

func (orgSource) Requirements(context.Context, storage.Q, authorization.Subject, string) ([]Requirement, error) {
	return nil, nil
}

func (s orgSource) OrgPolicy(context.Context, storage.Q, string) (*OrgPolicy, error) {
	return s.pol, nil
}

func has(refs []Ref, id string) bool {
	return strings.Contains(","+ids_(refs)+",", ","+id+",")
}

// TestOrganizationContentAlwaysPrevails is the hard-coded rule: whenever
// local and organization content conflict, the organization wins, whatever
// tier, priority or declarations the local side uses.
func TestOrganizationContentAlwaysPrevails(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	// A local Tier 1 rule with the highest priority against an organization
	// Tier 2 rule in the same conflict group.
	local := e.create(own, ruleDoc("Local", 1, 1, always, "", `[]`), `{"conflict_group":"g","supersedes":[]}`)
	org := e.create(own, ruleDoc("Org", 2, 1000, always, "", `[]`), `{"conflict_group":"g"}`)
	e.setTrust(org.ResourceID, "organization_trusted")
	r := e.eval(own, Request{})
	if !has(r.ConditionalResources, org.ResourceID) || has(r.MandatoryResources, local.ResourceID) || omission(r, local.ResourceID) != OmitOverridden ||
		r.Status != rules.StatusComplete {
		t.Fatalf("org vs local tier 1: %s m=%s c=%s %+v", r.Status, ids_(r.MandatoryResources), ids_(r.ConditionalResources), r.Omissions)
	}
	// The local side declaring the conflict itself changes nothing.
	l2 := e.create(own, ruleDoc("Local2", 1, 1, always, "", `[]`), `{"conflicts_with":["`+org.ResourceID+`"]}`)
	r = e.eval(own, Request{})
	if omission(r, l2.ResourceID) != OmitOverridden || !has(r.ConditionalResources, org.ResourceID) {
		t.Fatalf("declared by local: %+v", r.Omissions)
	}
}

func TestCallerCannotRemoveOrganizationContent(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	org := e.create(own, factDoc("Org", "", `[]`), `{"tier":2,"matching":`+match(always)+`}`)
	e.setTrust(org.ResourceID, "organization_trusted")
	local := e.create(own, factDoc("Local", "", `[]`), `{"tier":2,"matching":`+match(always)+`}`)
	// Exclusions remove local content but never organization content.
	ctx := reqCtx(t, `{"exclusions":["`+org.ResourceID+`","`+local.ResourceID+`"]}`)
	r := e.eval(own, Request{Context: ctx})
	if !has(r.ConditionalResources, org.ResourceID) || has(r.ConditionalResources, local.ResourceID) || omission(r, local.ResourceID) != OmitExcluded ||
		!hasError(r, ErrOrgOverride, org.ResourceID) {
		t.Fatalf("exclusions: %s %+v %+v", ids_(r.ConditionalResources), r.Omissions, r.Errors)
	}
	// Excluding by type: same rule.
	r = e.eval(own, Request{Context: reqCtx(t, `{"exclusions":["fact"]}`)})
	if !has(r.ConditionalResources, org.ResourceID) || has(r.ConditionalResources, local.ResourceID) {
		t.Fatalf("type exclusion: %s", ids_(r.ConditionalResources))
	}
	// A type filter narrows local content only.
	r = e.eval(own, Request{ResourceTypes: []string{"skill"}})
	if ids_(r.ConditionalResources) != org.ResourceID {
		t.Fatalf("type filter: %s", ids_(r.ConditionalResources))
	}
	// Explicitly requested organization content cannot be excluded either.
	ex := reqCtx(t, `{"explicit_resource_ids":["`+org.ResourceID+`"],"exclusions":["`+org.ResourceID+`"]}`)
	if r = e.eval(own, Request{Context: ex}); !has(r.ConditionalResources, org.ResourceID) {
		t.Fatalf("explicit exclusion: %+v", r.Omissions)
	}
}

func TestOrganizationMandates(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	// An organization Tier 2 resource that would not match this context.
	org := e.create(own, ruleDoc("Org", 2, 5, cond("language", "equals", `"cobol"`), "", `[]`), "")
	e.setTrust(org.ResourceID, "organization_trusted")
	r := e.eval(own, Request{Context: reqCtx(t, `{"language":"go"}`)})
	if has(r.MandatoryResources, org.ResourceID) || has(r.ConditionalResources, org.ResourceID) {
		t.Fatal("baseline should not select it")
	}
	pol := &OrgPolicy{Mandates: []Mandate{{ResourceID: org.ResourceID}}, PayloadHashes: map[string]string{}}
	e.eng.Requirements = orgSource{pol}
	r = e.eval(own, Request{Context: reqCtx(t, `{"language":"go"}`)})
	var ref *Ref
	for i := range r.MandatoryResources {
		if r.MandatoryResources[i].ResourceID == org.ResourceID {
			ref = &r.MandatoryResources[i]
		}
	}
	if ref == nil || ref.Reason != ReasonOrgMandate || ref.Tier != 1 || r.Status != rules.StatusComplete {
		t.Fatalf("mandate: %s %+v", r.Status, r.MandatoryResources)
	}
	// The organization's declared digest must match the delivered content.
	pol.PayloadHashes[org.ResourceID] = strings.Repeat("0", 64)
	r = e.eval(own, Request{})
	if !hasError(r, ErrMandatoryCorrupt, org.ResourceID) || r.MandatoryComplete {
		t.Fatalf("digest mismatch: %s %+v", r.Status, r.Errors)
	}
	pol.PayloadHashes[org.ResourceID] = ref.ContentSHA256
	if r = e.eval(own, Request{}); r.Status != rules.StatusComplete {
		t.Fatalf("digest match: %s %+v", r.Status, r.Errors)
	}
	// A pinned revision that is not the current one cannot be honored.
	other := ids.New()
	pol.Mandates[0].RevisionID = &other
	if r = e.eval(own, Request{}); !hasError(r, ErrMandatoryUnavailable, org.ResourceID) || r.MandatoryComplete {
		t.Fatalf("pinned: %s %+v", r.Status, r.Errors)
	}
	pol.Mandates[0].RevisionID = nil
	// Absent resources make the mandatory set incomplete; never skipped.
	missing := ids.New()
	pol.Mandates = append(pol.Mandates, Mandate{ResourceID: missing})
	if r = e.eval(own, Request{}); !hasError(r, ErrMandatoryUnavailable, missing) || r.Status != rules.StatusMandatoryIncomplete {
		t.Fatalf("missing: %s %+v", r.Status, r.Errors)
	}
	// A local resource cannot satisfy an organization mandate.
	local := e.create(own, factDoc("Local", "", `[]`), "")
	pol.Mandates = []Mandate{{ResourceID: local.ResourceID}}
	if r = e.eval(own, Request{}); !hasError(r, ErrMandatoryInvalid, local.ResourceID) || has(r.MandatoryResources, local.ResourceID) {
		t.Fatalf("local mandate: %s %+v", r.Status, r.Errors)
	}
}

func TestOrganizationRestrictions(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	localRule := e.create(own, ruleDoc("Local", 1, 1, always, "", `[]`), "")
	localFact := e.create(own, factDoc("Fact", "", `[]`), `{"tier":2,"matching":`+match(always)+`}`)
	org := e.create(own, factDoc("OrgFact", "", `[]`), `{"tier":2,"matching":`+match(always)+`}`)
	e.setTrust(org.ResourceID, "organization_trusted")
	pol := &OrgPolicy{Restrictions: []Restriction{{ID: "no-local-rule", ResourceIDs: []string{localRule.ResourceID}}, {ID: "no-facts", ResourceTypes: []string{"fact"}}}}
	e.eng.Requirements = orgSource{pol}
	r := e.eval(own, Request{})
	// A restriction overrides a local Tier 1 rule without failing the evaluation.
	if has(r.MandatoryResources, localRule.ResourceID) || omission(r, localRule.ResourceID) != OmitRestricted || r.Status != rules.StatusComplete {
		t.Fatalf("restricted tier 1: %s %+v", r.Status, r.Omissions)
	}
	// Type restrictions withhold local content but never organization content.
	if has(r.ConditionalResources, localFact.ResourceID) || omission(r, localFact.ResourceID) != OmitRestricted || !has(r.ConditionalResources, org.ResourceID) {
		t.Fatalf("type restriction: %s %+v", ids_(r.ConditionalResources), r.Omissions)
	}
	// An explicit request for restricted content is reported, not served.
	r = e.eval(own, Request{Context: reqCtx(t, `{"explicit_resource_ids":["`+localFact.ResourceID+`"]}`)})
	n := 0
	for _, o := range r.Omissions {
		if o.ResourceID == localFact.ResourceID {
			n++
			if o.Reason != OmitRestricted {
				t.Fatalf("explicit restricted omission %+v", o)
			}
		}
	}
	if has(r.ConditionalResources, localFact.ResourceID) || n != 1 {
		t.Fatalf("explicit request: served or reported %d times", n)
	}
	// Authority-limited restriction: only imported content; local stays.
	pol.Restrictions = []Restriction{{ID: "imported-facts", ResourceTypes: []string{"fact"}, Authorities: []string{AuthorityImported}}}
	if r = e.eval(own, Request{}); !has(r.ConditionalResources, localFact.ResourceID) {
		t.Fatalf("authority-limited: %s", ids_(r.ConditionalResources))
	}
	// Even a restriction naming organization content by ID cannot withhold it.
	pol.Restrictions = []Restriction{{ID: "bad", ResourceIDs: []string{org.ResourceID}}}
	if r = e.eval(own, Request{}); !has(r.ConditionalResources, org.ResourceID) {
		t.Fatal("organization content restricted")
	}
}

// freshOrg is an organizational policy source with a freshness state.
type freshOrg struct {
	orgSource
	f Freshness
}

func (s freshOrg) Freshness(context.Context, storage.Q, time.Time) (Freshness, error) {
	return s.f, nil
}

// TestExpiredPolicyDisablesOrgRules is R-27 item 5, the Standing Rules
// Database behavior: once freshness expires under disable_organization_rules,
// organization content and mandates stop applying and local content keeps
// working. Every other expiry behavior keeps organization content.
func TestExpiredPolicyDisablesOrgRules(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	org := e.create(own, ruleDoc("Org", 1, 1, always, "", `[]`), "")
	e.setTrust(org.ResourceID, "organization_trusted")
	local := e.create(own, factDoc("Local", "", `[]`), `{"tier":2,"matching":`+match(always)+`}`)
	pol := &OrgPolicy{Mandates: []Mandate{{ResourceID: org.ResourceID}}, PayloadHashes: map[string]string{}}

	e.eng.Requirements = freshOrg{orgSource{pol}, Freshness{Expired: false, Behavior: BehaviorDisableOrg}}
	if r := e.eval(own, Request{}); !has(r.MandatoryResources, org.ResourceID) {
		t.Fatalf("fresh policy must apply org rules: %+v", r.Omissions)
	}
	e.eng.Requirements = freshOrg{orgSource{pol}, Freshness{Expired: true, Behavior: "continue_with_restrictions"}}
	if r := e.eval(own, Request{}); !has(r.MandatoryResources, org.ResourceID) {
		t.Fatalf("other behaviors keep org rules: %+v", r.Omissions)
	}
	e.eng.Requirements = freshOrg{orgSource{pol}, Freshness{Expired: true, Behavior: BehaviorDisableOrg}}
	r := e.eval(own, Request{})
	if has(r.MandatoryResources, org.ResourceID) || omission(r, org.ResourceID) != OmitOrgExpired {
		t.Fatalf("org rule still applies: m=%s %+v", ids_(r.MandatoryResources), r.Omissions)
	}
	if !has(r.ConditionalResources, local.ResourceID) || r.Status != rules.StatusComplete || !hasError(r, ErrPolicyStale, "") {
		t.Fatalf("local content and notice: %s %s %+v", r.Status, ids_(r.ConditionalResources), r.Errors)
	}
}

// lockOrg is an organizational source with the kill switch engaged or not.
type lockOrg struct {
	orgSource
	text string
}

func (s lockOrg) Lockdown(context.Context, storage.Q) (string, error) { return s.text, nil }

// TestLockdownDeliversOnlyTheLockdownRule is the evaluation half of the kill
// switch (R-27 item 3): while engaged nothing is delivered, mandates included,
// and the result is blocked with the organization's rule text.
func TestLockdownDeliversOnlyTheLockdownRule(t *testing.T) {
	e := newEnv(t)
	own := e.own()
	rule := e.create(own, ruleDoc("Local", 1, 1, always, "", `[]`), "")
	e.eng.Requirements = lockOrg{orgSource{&OrgPolicy{}}, ""}
	if r := e.eval(own, Request{}); !has(r.MandatoryResources, rule.ResourceID) || r.Status != rules.StatusComplete {
		t.Fatalf("switch off: %s %+v", r.Status, r.Errors)
	}
	e.eng.Requirements = lockOrg{orgSource{&OrgPolicy{}}, "STOP: incident."}
	r := e.eval(own, Request{})
	if r.Status != rules.StatusBlocked || len(r.MandatoryResources) != 0 || len(r.ConditionalResources) != 0 || !hasError(r, ErrLockdown, "") {
		t.Fatalf("switch on: %s m=%s %+v", r.Status, ids_(r.MandatoryResources), r.Errors)
	}
	if r.Errors[0].Message != "STOP: incident." {
		t.Fatalf("rule text: %q", r.Errors[0].Message)
	}
}
