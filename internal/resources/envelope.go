package resources

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/lexmatch"
	"github.com/NMBR5sgit/Synlibra/internal/rules"
	"github.com/NMBR5sgit/Synlibra/internal/semver"
)

// Envelope identity (RPS §5.2).
const (
	FormatName    = "synlibra.resource"
	FormatVersion = "1.0.0"
)

// CompatibilityLevel is the resource-contract version this Core implements.
// compatibility.minimum/maximum_core_version are compared against it, not
// against the build version string, which carries pre-release tags until the
// 1.0 release (R-15).
const CompatibilityLevel = "1.0.0"

// Limits (RPS §16 "configured size and nesting limits", R-15).
const (
	MaxInlineContent = 64 << 10 // canonical authored document bytes
	MaxTags          = 64
	MaxDependencies  = 128
	MaxAttachments   = 64
	MaxTriggers      = 64
)

// ManagedFields are assigned by Core and must be absent from authored input:
// they identify the stored revision, so a client can never choose them.
var ManagedFields = []string{"id", "revision_id", "revision_sequence", "created_at", "updated_at"}

// resourceFeatures are resource-format feature identifiers a compatibility
// declaration may require in addition to the Core API features.
var resourceFeatures = []string{"resource.attachments", "resource.dependencies", "resource.revisions"}

// Dependency is a validated dependency declaration (RPS §8).
type Dependency struct {
	ResourceID        string
	PublisherID       *string
	VersionConstraint string
	Required          bool
	PinnedRevisionID  *string
}

// Attachment is a validated attachment declaration (RPS §9).
type Attachment struct {
	Name, SHA256, MediaType string
	Size                    int64
	Required                bool
}

// Path is the attachment's content-addressed archive path (RPS §9).
func (a Attachment) Path() string {
	return "blobs/sha256/" + a.SHA256[:2] + "/" + a.SHA256[2:4] + "/" + a.SHA256
}

// Member is a static collection member.
type Member struct {
	ResourceID string
	Required   bool
}

// RuleInfo is what a standing rule payload contributes to its profile.
type RuleInfo struct {
	Tier, Priority int
	Matching       any
	UnknownContext string
}

// Document is a validated authored resource document (managed fields absent).
type Document struct {
	Tree         map[string]any
	Type         string
	Name         string
	Description  string
	Version      string
	PublisherID  string
	Tags         []string
	Dependencies []Dependency
	Attachments  []Attachment
	Payload      map[string]any
	Rule         *RuleInfo
	Members      []Member
	// Canonical is the RFC 8785 form of Tree; its SHA-256 is the content hash.
	Canonical []byte
}

// Validator validates documents. Features is the set of feature identifiers
// a document may require (Core API features plus resource features).
type Validator struct {
	features map[string]bool
}

// NewValidator returns a validator accepting the given Core features.
func NewValidator(coreFeatures []string) *Validator {
	f := map[string]bool{}
	for _, s := range append(append([]string{}, coreFeatures...), resourceFeatures...) {
		f[s] = true
	}
	return &Validator{features: f}
}

// Supports reports whether a feature identifier may be required.
func (v *Validator) Supports(feature string) bool { return v.features[feature] }

// Parse validates an authored document tree (decoded by the strict decoder)
// and returns it with its canonical form. Validation errors are wire errors
// (CORE.RESOURCE.INVALID_CONTENT).
func (v *Validator) Parse(raw any) (*Document, error) {
	d, err := v.parse(raw)
	return d, toWire(err)
}

func (v *Validator) parse(raw any) (*Document, error) {
	top, err := object(raw, "$", "envelope")
	if err != nil {
		return nil, err
	}
	if top["format"] != FormatName {
		return nil, bad("$.format", "must be %q", FormatName)
	}
	if top["format_version"] != FormatVersion {
		return nil, bad("$.format_version", "unsupported format version (supported: %s)", FormatVersion)
	}
	d := &Document{Tree: top}
	if err := v.metadata(top["resource"], d); err != nil {
		return nil, err
	}
	if d.Dependencies, err = dependencies(top["dependencies"]); err != nil {
		return nil, err
	}
	if d.Attachments, err = attachments(top["attachments"]); err != nil {
		return nil, err
	}
	p, ok := top["payload"].(map[string]any)
	if !ok {
		return nil, bad("$.payload", "must be an object")
	}
	d.Payload = p
	if err := validatePayload(d); err != nil {
		return nil, err
	}
	c, err := canonjson.Marshal(top)
	if err != nil {
		return nil, bad("$", "cannot be canonicalized")
	}
	if len(c) > MaxInlineContent {
		return nil, bad("$", "canonical document exceeds %d bytes; store large content as attachments", MaxInlineContent)
	}
	d.Canonical = c
	return d, nil
}

func (v *Validator) metadata(x any, d *Document) error {
	const p = "$.resource"
	m, ok := x.(map[string]any)
	if !ok {
		return bad(p, "must be an object")
	}
	for _, k := range ManagedFields {
		if _, present := m[k]; present {
			return bad(p+"."+k, "is assigned by Core and must be omitted")
		}
	}
	// Validate against the full shape with the managed fields stood in.
	probe := make(map[string]any, len(m)+len(ManagedFields))
	for k, val := range m {
		probe[k] = val
	}
	for _, k := range ManagedFields {
		probe[k] = nil
	}
	if _, err := object(probe, p, "resource"); err != nil {
		return err
	}
	var err error
	if d.Type, err = reqText(m, "type", p, 1, 128); err != nil {
		return err
	}
	if _, ok := payloads[d.Type]; !ok {
		return bad(p+".type", "unregistered resource type")
	}
	if d.Name, err = reqText(m, "name", p, 1, 256); err != nil {
		return err
	}
	if d.Description, _, err = text(m, "description", p, textOpt{max: 8192, multiline: true}); err != nil {
		return err
	}
	ver, _ := m["version"].(string)
	if !semver.Valid(ver) || len(ver) > 128 {
		return bad(p+".version", "must be a Semantic Versioning 2.0.0 version of at most 128 characters")
	}
	d.Version = ver
	pub, err := object(m["publisher"], p+".publisher", "publisher")
	if err != nil {
		return err
	}
	if d.PublisherID, err = reqText(pub, "id", p+".publisher", 1, 128); err != nil {
		return err
	}
	if _, err = reqText(pub, "name", p+".publisher", 1, 256); err != nil {
		return err
	}
	if h, ok, err := text(pub, "homepage", p+".publisher", textOpt{min: 1, max: 2048}); err != nil {
		return err
	} else if ok {
		if err := httpsURL(h, p+".publisher.homepage"); err != nil {
			return err
		}
	}
	if d.Tags, err = stringList(m["tags"], p+".tags", listOpt{maxItems: MaxTags, unique: true, item: textOpt{min: 1, max: 128}}); err != nil {
		return err
	}
	if err := license(m["license"]); err != nil {
		return err
	}
	return v.compatibility(m["compatibility"])
}

// spdxRe accepts SPDX license identifiers, LicenseRef-/DocumentRef- custom
// identifiers and simple AND/OR/WITH expressions (RPS §5.5).
var spdxRe = regexp.MustCompile(`^\(?[A-Za-z0-9][A-Za-z0-9.+:-]*\)?( (AND|OR|WITH) \(?[A-Za-z0-9][A-Za-z0-9.+:-]*\)?)*$`)

func license(x any) error {
	const p = "$.resource.license"
	m, err := object(x, p, "license")
	if err != nil {
		return err
	}
	if s, ok, err := text(m, "spdx", p, textOpt{min: 1, max: 128, nullable: true}); err != nil {
		return err
	} else if ok && !spdxRe.MatchString(s) {
		return bad(p+".spdx", "must be an SPDX license identifier or expression")
	}
	if u, ok, err := text(m, "url", p, textOpt{min: 1, max: 2048, nullable: true}); err != nil {
		return err
	} else if ok {
		return httpsURL(u, p+".url")
	}
	return nil
}

func (v *Validator) compatibility(x any) error {
	const p = "$.resource.compatibility"
	m, err := object(x, p, "compatibility")
	if err != nil {
		return err
	}
	minS, _ := m["minimum_core_version"].(string)
	minV, err := semver.Parse(minS)
	if err != nil || len(minS) > 64 {
		return bad(p+".minimum_core_version", "must be a Semantic Versioning 2.0.0 version")
	}
	level, _ := semver.Parse(CompatibilityLevel)
	if semver.Compare(level, minV) < 0 {
		return bad(p+".minimum_core_version", "requires a newer Core (this Core implements %s)", CompatibilityLevel)
	}
	if mx := m["maximum_core_version"]; mx != nil {
		s, _ := mx.(string)
		maxV, err := semver.Parse(s)
		if err != nil || len(s) > 64 {
			return bad(p+".maximum_core_version", "must be a Semantic Versioning 2.0.0 version or null")
		}
		if semver.Compare(maxV, minV) < 0 {
			return bad(p+".maximum_core_version", "must not be lower than minimum_core_version")
		}
		if semver.Compare(level, maxV) > 0 {
			return bad(p+".maximum_core_version", "excludes this Core (%s)", CompatibilityLevel)
		}
	}
	if rf, ok := m["required_features"]; ok {
		fs, err := stringList(rf, p+".required_features", listOpt{maxItems: 128, unique: true, item: textOpt{min: 1, max: 128}})
		if err != nil {
			return err
		}
		for i, f := range fs {
			if !v.features[f] {
				return bad(fmt.Sprintf("%s.required_features[%d]", p, i), "unsupported required feature")
			}
		}
	}
	return nil
}

func dependencies(x any) ([]Dependency, error) {
	const p = "$.dependencies"
	a, ok := x.([]any)
	if !ok {
		return nil, bad(p, "must be an array")
	}
	if len(a) > MaxDependencies {
		return nil, bad(p, "has more than %d items", MaxDependencies)
	}
	seen := map[string]bool{}
	out := make([]Dependency, 0, len(a))
	for i, x := range a {
		ip := fmt.Sprintf("%s[%d]", p, i)
		m, err := object(x, ip, "dependency")
		if err != nil {
			return nil, err
		}
		var d Dependency
		id, _ := m["resource_id"].(string)
		if !IsUUIDv7(id) {
			return nil, bad(ip+".resource_id", "must be a lowercase UUIDv7")
		}
		if seen[id] {
			return nil, bad(ip+".resource_id", "duplicate dependency")
		}
		seen[id] = true
		d.ResourceID = id
		if s, ok, err := text(m, "publisher_id", ip, textOpt{min: 1, max: 128}); err != nil {
			return nil, err
		} else if ok {
			d.PublisherID = &s
		}
		vc, _ := m["version_constraint"].(string)
		if !semver.ValidConstraint(vc) {
			return nil, bad(ip+".version_constraint", "must be a semantic version constraint")
		}
		d.VersionConstraint = vc
		if d.Required, err = boolean(m, "required", ip); err != nil {
			return nil, err
		}
		if d.PinnedRevisionID, err = uuidOrNull(m["pinned_revision_id"], ip+".pinned_revision_id"); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

var mediaTypeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,62}/[a-z0-9][a-z0-9!#$&^_.+-]{0,62}$`)

func attachments(x any) ([]Attachment, error) {
	const p = "$.attachments"
	a, ok := x.([]any)
	if !ok {
		return nil, bad(p, "must be an array")
	}
	if len(a) > MaxAttachments {
		return nil, bad(p, "has more than %d items", MaxAttachments)
	}
	seenName, seenHash := map[string]bool{}, map[string]bool{}
	out := make([]Attachment, 0, len(a))
	for i, x := range a {
		ip := fmt.Sprintf("%s[%d]", p, i)
		m, err := object(x, ip, "attachment")
		if err != nil {
			return nil, err
		}
		var at Attachment
		if at.Name, err = reqText(m, "name", ip, 1, 256); err != nil {
			return nil, err
		}
		at.SHA256, _ = m["sha256"].(string)
		if !sha256Re.MatchString(at.SHA256) {
			return nil, bad(ip+".sha256", "must be a lowercase hex SHA-256 digest")
		}
		path, _ := m["path"].(string)
		if path != "blobs/sha256/"+at.SHA256[:2]+"/"+at.SHA256[2:4]+"/"+at.SHA256 {
			return nil, bad(ip+".path", "must be the content-addressed path of sha256")
		}
		if at.Size, err = integer(m["size"], ip+".size", 0, 1<<53); err != nil {
			return nil, err
		}
		at.MediaType, _ = m["media_type"].(string)
		if !mediaTypeRe.MatchString(at.MediaType) {
			return nil, bad(ip+".media_type", "must be a lowercase type/subtype media type")
		}
		if at.Required, err = boolean(m, "required", ip); err != nil {
			return nil, err
		}
		if seenName[at.Name] || seenHash[at.SHA256] {
			return nil, bad(ip, "duplicate attachment")
		}
		seenName[at.Name], seenHash[at.SHA256] = true, true
		out = append(out, at)
	}
	return out, nil
}

// Managed are the Core-assigned identity values injected when rendering.
type Managed struct {
	ID, RevisionID       string
	RevisionSequence     int64
	CreatedAt, UpdatedAt string
}

// Render returns the full RPS document: the authored tree with the managed
// fields injected. The input tree is not modified.
func Render(tree map[string]any, m Managed) map[string]any {
	out := make(map[string]any, len(tree))
	for k, v := range tree {
		out[k] = v
	}
	src, _ := tree["resource"].(map[string]any)
	res := make(map[string]any, len(src)+len(ManagedFields))
	for k, v := range src {
		res[k] = v
	}
	res["id"], res["revision_id"], res["revision_sequence"] = m.ID, m.RevisionID, m.RevisionSequence
	res["created_at"], res["updated_at"] = m.CreatedAt, m.UpdatedAt
	out["resource"] = res
	return out
}

// Trust levels in ascending order (DB §4.7).
var trustRank = map[string]int{"untrusted": 0, "verified": 1, "locally_trusted": 2, "organization_trusted": 3, "system_trusted": 4}

// Profile is the Core-local retrieval profile stored in retrieval_json (R-10).
type Profile struct {
	Tier          int      `json:"tier"`
	EffectiveTier int      `json:"effective_tier"`
	Priority      int      `json:"priority"`
	Matching      any      `json:"matching"`
	Triggers      []string `json:"triggers"`
	// Lexical is the explicit text-matching metadata of the Standing Rules
	// Database engine (R-27). Triggers feed the same engine.
	Lexical *lexmatch.Spec `json:"lexical,omitempty"`
	// Evaluation declarations (MATCH §6.4, §10.3, R-17). UnknownContext is
	// the conservative behavior when the matching condition is unknown;
	// empty means none is declared. Conflict declarations are Core-local
	// like the rest of the profile.
	UnknownContext string   `json:"unknown_context,omitempty"`
	ConflictGroup  string   `json:"conflict_group,omitempty"`
	ConflictsWith  []string `json:"conflicts_with,omitempty"`
	Supersedes     []string `json:"supersedes,omitempty"`
}

// Warning is a non-fatal validation finding recorded in the revision's
// validation report.
type Warning struct {
	Code string `json:"code"`
	Path string `json:"path"`
}

// Default profile for non-rule types (R-10).
const (
	DefaultTier     = 2
	DefaultPriority = 500
	// MaxRelations bounds conflicts_with and supersedes.
	MaxRelations = 64
)

// BuildProfile derives the retrieval profile. For standing rules it comes from
// payload.rule and only triggers may be supplied; for other types the caller
// may set tier, priority, matching and triggers. A declared Tier 1 needs trust
// level locally_trusted or higher, otherwise the resource is indexed as Tier 2
// with a warning: content can never self-elevate (R-10).
func BuildProfile(d *Document, retrieval any, trust string) (Profile, []Warning, error) {
	p, w, err := buildProfile(d, retrieval, trust)
	return p, w, toWire(err)
}

func buildProfile(d *Document, retrieval any, trust string) (Profile, []Warning, error) {
	const rp = "$.retrieval"
	pr := Profile{Tier: DefaultTier, Priority: DefaultPriority, Triggers: []string{}}
	var m map[string]any
	if retrieval != nil {
		var err error
		if m, err = object(retrieval, rp, "retrieval"); err != nil {
			return pr, nil, err
		}
	}
	if d.Rule != nil {
		for _, k := range []string{"tier", "priority", "matching"} {
			if _, ok := m[k]; ok {
				return pr, nil, bad(rp+"."+k, "is derived from payload.rule for standing rules")
			}
		}
		if _, ok := m["unknown_context"]; ok {
			return pr, nil, bad(rp+".unknown_context", "is derived from payload.rule.behavior for standing rules")
		}
		pr.Tier, pr.Priority, pr.Matching, pr.UnknownContext = d.Rule.Tier, d.Rule.Priority, d.Rule.Matching, d.Rule.UnknownContext
	} else {
		if t, ok := m["tier"]; ok {
			n, err := integer(t, rp+".tier", 1, 2)
			if err != nil {
				return pr, nil, err
			}
			pr.Tier = int(n)
		}
		if t, ok := m["priority"]; ok {
			n, err := integer(t, rp+".priority", 0, 1000)
			if err != nil {
				return pr, nil, err
			}
			pr.Priority = int(n)
		}
		if mt, ok := m["matching"]; ok && mt != nil {
			if err := rules.ValidateMatch(mt, rp+".matching"); err != nil {
				return pr, nil, err
			}
			pr.Matching = mt
		}
		if _, ok := m["unknown_context"]; ok {
			u, err := oneOf(m, "unknown_context", rp, "apply", "exclude", "require_clarification", "fail")
			if err != nil {
				return pr, nil, err
			}
			if pr.Tier == 1 && u == "exclude" {
				return pr, nil, bad(rp+".unknown_context", "Tier 1 resources cannot be excluded on unknown context")
			}
			pr.UnknownContext = u
		}
	}
	if _, ok := m["conflict_group"]; ok {
		g, err := ident(m, "conflict_group", rp)
		if err != nil {
			return pr, nil, err
		}
		pr.ConflictGroup = g
	}
	for _, k := range []string{"conflicts_with", "supersedes"} {
		v, ok := m[k]
		if !ok {
			continue
		}
		ids, err := stringList(v, rp+"."+k, listOpt{maxItems: MaxRelations, unique: true, item: textOpt{min: 36, max: 36}})
		if err != nil {
			return pr, nil, err
		}
		for i, id := range ids {
			if !IsUUIDv7(id) {
				return pr, nil, bad(fmt.Sprintf("%s.%s[%d]", rp, k, i), "must be a UUIDv7 resource identifier")
			}
		}
		if k == "conflicts_with" {
			pr.ConflictsWith = ids
		} else {
			pr.Supersedes = ids
		}
	}
	if t, ok := m["triggers"]; ok {
		ts, err := stringList(t, rp+".triggers", listOpt{maxItems: MaxTriggers, unique: true, item: textOpt{min: 1, max: 256}})
		if err != nil {
			return pr, nil, err
		}
		for i, s := range ts {
			if len(rules.Terms(s)) == 0 {
				return pr, nil, bad(fmt.Sprintf("%s.triggers[%d]", rp, i), "contains no searchable terms")
			}
			ts[i] = rules.NFC(s)
		}
		pr.Triggers = ts
	}
	if l, ok := m["lexical"]; ok && l != nil {
		b, err := json.Marshal(l)
		if err != nil {
			return pr, nil, bad(rp+".lexical", "must be a lexical matching object")
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		var sp lexmatch.Spec
		if err := dec.Decode(&sp); err != nil {
			return pr, nil, bad(rp+".lexical", "is not a valid lexical matching object")
		}
		if err := sp.Validate(); err != nil {
			return pr, nil, bad(rp+".lexical", "%s", err.Error())
		}
		pr.Lexical = &sp
	}
	pr.EffectiveTier = EffectiveTierFor(pr.Tier, trust)
	var warns []Warning
	if pr.EffectiveTier != pr.Tier {
		warns = append(warns, Warning{Code: "tier1_requires_local_trust", Path: "$.retrieval.tier"})
	}
	return pr, warns, nil
}

// EffectiveTierFor is the single rule deriving the tier a resource is indexed
// at: a declared Tier 1 needs trust level locally_trusted or higher, otherwise
// it is indexed as Tier 2. Content can never self-elevate (R-10); trust is
// raised only by a person (approval or resource.trust_change, R-27).
func EffectiveTierFor(declared int, trust string) int {
	if declared == 1 && trustRank[trust] < trustRank["locally_trusted"] {
		return 2
	}
	return declared
}

// Terms returns the search terms indexed for a document and profile: name,
// description, tags and triggers (R-05).
func Terms(d *Document, p Profile) []string {
	texts := append([]string{d.Name, d.Description}, d.Tags...)
	texts = append(texts, p.Triggers...)
	if p.Lexical != nil {
		texts = append(texts, p.Lexical.TriggerTerms...)
		texts = append(texts, p.Lexical.TriggerPhrases...)
	}
	return rules.Terms(texts...)
}

// sortedTypes returns the registered type identifiers.
func sortedTypes() []string {
	out := make([]string, 0, len(payloads))
	for t := range payloads {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Types returns the registered resource types (RPS §6).
func Types() []string { return sortedTypes() }

// ParseStored re-validates stored canonical content. Stored content was
// validated at write time; re-validation detects corruption or schema drift.
func (v *Validator) ParseStored(content string) (*Document, error) {
	tree, err := canonjson.Decode([]byte(content), 0)
	if err != nil {
		return nil, err
	}
	return v.Parse(tree)
}
