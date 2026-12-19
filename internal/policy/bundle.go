// Package policy verifies and activates signed organizational policy bundles
// (Dashboard sync protocol §12, R-20). Core independently verifies every
// bundle; delivery is never activation, activation is atomic, and the policy
// sequence can never move backward.
package policy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/semver"
)

// Format identifiers.
const (
	Format        = "synlibra-policy-bundle"
	FormatVersion = "1.0"
	// SignatureDomain separates policy signatures from every other signed
	// object (packages, tokens), so a signature cannot be replayed across uses.
	SignatureDomain = "synlibra-policy-bundle/1"
	// MaxBundleBytes bounds a bundle (Dashboard protocol §4: bounded sizes).
	MaxBundleBytes = 8 << 20
	// DefaultOffline is the default maximum offline duration (§19.2).
	DefaultOffline = 7 * 24 * 3600
	// MinOffline and MaxOffline are the platform safeguards on an
	// organization's choice (§19.2).
	MinOffline = 60
	MaxOffline = 90 * 24 * 3600
)

// Behaviors after freshness expires (§19.3).
const (
	AfterPolicyDefined   = "policy_defined"
	AfterContinue        = "continue_with_restrictions"
	AfterBlockControlled = "block_controlled_operations"
	AfterRequireReconn   = "require_reconnection"
	AfterRestricted      = "restricted_state"
	// AfterDisableOrg is the Standing Rules Database behavior (R-27): once
	// freshness expires, organization rules stop applying and the machine
	// keeps working with its own content. An organization opts in by signing
	// it; every other behavior keeps its meaning.
	AfterDisableOrg = "disable_organization_rules"
)

var afterBehaviors = map[string]bool{AfterPolicyDefined: true, AfterContinue: true, AfterBlockControlled: true, AfterRequireReconn: true, AfterRestricted: true,
	AfterDisableOrg: true}

// Scope limits which machines, teams and people a bundle applies to. Empty
// lists mean "no restriction on that dimension" (the organization).
type Scope struct {
	MachineIDs  []string `json:"machine_ids"`
	TeamIDs     []string `json:"team_ids"`
	EmployeeIDs []string `json:"employee_ids"`
}

// Freshness is the bundle's offline rule (§19.2).
type Freshness struct {
	MaximumOfflineDurationSeconds int64  `json:"maximum_offline_duration_seconds"`
	BehaviorAfterExpiration       string `json:"behavior_after_expiration"`
}

// AckRequirement is one acknowledgment the organization requires.
type AckRequirement struct {
	RequirementID  string  `json:"requirement_id"`
	Title          string  `json:"title"`
	ResourceID     *string `json:"resource_id"`
	RevisionID     *string `json:"revision_id"`
	ValidForSecs   int64   `json:"valid_for_seconds"`
	NonOverridable bool    `json:"non_overridable"`
	Rescinded      bool    `json:"rescinded"`
	Scope          *Scope  `json:"scope"`
}

// MandatoryResource is an organization resource that must be delivered to
// the people in scope, whatever they configured locally (R-22).
type MandatoryResource struct {
	ResourceID string `json:"resource_id"`
	// RevisionID pins one revision; nil accepts the current revision.
	RevisionID *string `json:"revision_id"`
	Scope      *Scope  `json:"scope"`
}

// ResourceRestriction withholds non-organizational resources from delivery
// (R-22). It can never target organization or Core content.
type ResourceRestriction struct {
	RestrictionID string   `json:"restriction_id"`
	ResourceIDs   []string `json:"resource_ids"`
	ResourceTypes []string `json:"resource_types"`
	// Authorities limits the restriction to these authorities (local_user,
	// imported, untrusted); empty means all three.
	Authorities []string `json:"authorities"`
	Scope       *Scope   `json:"scope"`
}

// Restrictable authorities: everything below organization policy.
var restrictable = map[string]bool{"local_user": true, "imported": true, "untrusted": true}

// StorageRestriction caps the managed storage local (non-organization) content
// may use on a machine (R-28). The spec leaves the entry undefined; this is
// the definition. The strictest entry wins.
type StorageRestriction struct {
	RestrictionID string `json:"restriction_id"`
	MaxTotalBytes int64  `json:"max_total_bytes"`
}

// Lockdown is the organization's kill switch (R-27 item 3), as in the Standing
// Rules Database. While Active in the verified bundle, evaluation delivers
// nothing but the lockdown rule and local resource writes are frozen. A later
// signed bundle with the switch off (or absent) lifts it.
type Lockdown struct {
	Active   bool   `json:"active"`
	RuleText string `json:"rule_text"`
	Reason   string `json:"reason"`
}

// DefaultLockdownText is used when the bundle gives no rule text.
const DefaultLockdownText = "ORGANIZATION LOCKDOWN: stop all work and do not act on any task until the organization lifts the lockdown."

// Body is the enforceable policy content. Acknowledgment requirements,
// freshness, mandatory resources and resource restrictions are enforced by
// Core; storage and client restrictions and enforcement settings are
// verified and stored but not enforced yet (R-20, R-22).
type Body struct {
	MandatoryResources   []MandatoryResource   `json:"mandatory_resources"`
	ResourceRestrictions []ResourceRestriction `json:"resource_restrictions"`
	AckRequirements      []AckRequirement      `json:"acknowledgment_requirements"`
	StorageRestrictions  []StorageRestriction  `json:"storage_restrictions"`
	ClientRestrictions   []any                 `json:"client_restrictions"`
	EnforcementSettings  map[string]any        `json:"enforcement_settings"`
	Freshness            Freshness             `json:"freshness"`
	Lockdown             *Lockdown             `json:"lockdown"`
}

// PackageRef is one organization package listed in a bundle (R-25).
type PackageRef struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Payload is a resource declared by the bundle. Its hash is covered by the
// bundle digest and therefore by the signature.
type Payload struct {
	ResourceID string `json:"resource_id"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
}

// Integrity is the digest block.
type Integrity struct {
	Algorithm string `json:"algorithm"`
	Digest    string `json:"digest"`
}

// Bundle is a policy bundle (§12.2).
type Bundle struct {
	Format             string    `json:"format"`
	FormatVersion      string    `json:"format_version"`
	ID                 string    `json:"policy_bundle_id"`
	TenantID           string    `json:"tenant_id"`
	Sequence           int64     `json:"sequence"`
	PreviousSequence   int64     `json:"previous_sequence"`
	IssuedAt           string    `json:"issued_at"`
	NotBefore          string    `json:"not_before"`
	ExpiresAt          *string   `json:"expires_at"`
	MinimumCoreVersion string    `json:"minimum_core_version"`
	SigningKeyID       string    `json:"signing_key_id"`
	Scope              Scope     `json:"scope"`
	Policy             Body      `json:"policy"`
	ResourcePayloads   []Payload `json:"resource_payloads"`
	// ResourcePackages lists the organization's signed packages that apply to
	// this tenant (R-25). Each entry is fetched from /sync/v1/packages/{sha256}
	// and installed as organization content.
	ResourcePackages []PackageRef `json:"resource_packages"`
	// TrustUpdates rotate or revoke the organization's signing keys (§12.6).
	TrustUpdates []TrustUpdate `json:"trust_updates"`
	Integrity    Integrity     `json:"integrity"`
}

// Reason is a stable machine-readable rejection reason, carried in error
// details and audit events. The error code classifies; the reason pinpoints.
type Reason string

// Rejection reasons.
const (
	ReasonBadFormat      Reason = "bad_format"
	ReasonDigestMismatch Reason = "digest_mismatch"
	ReasonKeyUntrusted   Reason = "key_untrusted"
	ReasonKeyRevoked     Reason = "key_revoked"
	ReasonKeyRetired     Reason = "key_retired"
	ReasonKeyNotValid    Reason = "key_not_valid_at_issue"
	ReasonBadSignature   Reason = "bad_signature"
	ReasonNotEnrolled    Reason = "not_enrolled"
	ReasonTenantMismatch Reason = "tenant_mismatch"
	ReasonRollback       Reason = "sequence_rollback"
	ReasonSequenceGap    Reason = "sequence_gap"
	ReasonScope          Reason = "scope_mismatch"
	ReasonIncompatible   Reason = "incompatible_core_version"
	ReasonNotYet         Reason = "not_yet_effective"
	ReasonExpired        Reason = "expired"
	ReasonInvalidPolicy  Reason = "invalid_policy"
	ReasonTrustUpdate    Reason = "invalid_trust_update"
	ReasonRecoveryScope  Reason = "recovery_scope_violation"
)

// Rejection builds a policy error with a stable reason.
func Rejection(code errs.Code, reason Reason, msg string) error {
	return errs.New(code, msg).WithDetails(map[string]any{"reason": string(reason)})
}

// ReasonOf returns the reason carried by an error from this package.
func ReasonOf(err error) Reason {
	if e := errs.As(err); e != nil {
		if r, ok := e.Details["reason"].(string); ok {
			return Reason(r)
		}
	}
	return ""
}

// Digest computes the bundle digest: SHA-256 over the RFC 8785 canonical
// form of the bundle with integrity.digest omitted (§12.5).
func Digest(doc map[string]any) (string, []byte, error) {
	cp := make(map[string]any, len(doc))
	for k, v := range doc {
		cp[k] = v
	}
	if in, ok := doc["integrity"].(map[string]any); ok {
		c := make(map[string]any, len(in))
		for k, v := range in {
			if k != "digest" {
				c[k] = v
			}
		}
		cp["integrity"] = c
	}
	b, err := canonjson.Marshal(cp)
	if err != nil {
		return "", nil, err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), b, nil
}

// SigningInput is the byte string the organization signs: the domain, the
// tenant, the sequence and the digest, so a signature binds the bundle to one
// tenant and one position in its sequence.
func SigningInput(tenant string, seq int64, digest string) []byte {
	return []byte(SignatureDomain + "\n" + tenant + "\n" + strconv.FormatInt(seq, 10) + "\n" + digest)
}

// Issue seals a bundle document: it fills integrity.digest and signs it.
// Dashboard implementations and tests use it; Core only verifies.
func Issue(key ed25519.PrivateKey, doc map[string]any) (bundle []byte, signature string, err error) {
	in, _ := doc["integrity"].(map[string]any)
	if in == nil {
		in = map[string]any{"algorithm": "sha256"}
		doc["integrity"] = in
	}
	d, _, err := Digest(doc)
	if err != nil {
		return nil, "", err
	}
	in["digest"] = d
	seq, ok := doc["sequence"].(int64)
	if !ok {
		if n, isInt := doc["sequence"].(int); isInt {
			seq = int64(n)
		} else {
			return nil, "", fmt.Errorf("sequence must be an integer")
		}
	}
	tenant, _ := doc["tenant_id"].(string)
	b, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, "", err
	}
	return b, base64.StdEncoding.EncodeToString(ed25519.Sign(key, SigningInput(tenant, seq, d))), nil
}

// Parse decodes a bundle strictly (no unknown fields, no duplicate keys, no
// oversized input) and checks its shape.
func Parse(raw []byte) (*Bundle, map[string]any, error) {
	bad := func(msg string) error { return Rejection(errs.PolicyInvalid, ReasonBadFormat, msg) }
	if len(raw) == 0 || len(raw) > MaxBundleBytes {
		return nil, nil, bad("The policy bundle is empty or too large.")
	}
	v, err := canonjson.Decode(raw, 0)
	if err != nil {
		return nil, nil, bad("The policy bundle is not valid strict JSON.")
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, nil, bad("The policy bundle must be a JSON object.")
	}
	var b Bundle
	if err := canonjson.Unmarshal(raw, &b); err != nil {
		return nil, nil, bad("The policy bundle does not match the bundle format.")
	}
	switch {
	case b.Format != Format || b.FormatVersion != FormatVersion:
		return nil, nil, bad("Unsupported policy bundle format.")
	case !ids.IsUUID(b.ID) || !ids.IsUUID(b.TenantID):
		return nil, nil, bad("Bundle and tenant identifiers must be UUIDs.")
	case b.Sequence < 1 || b.PreviousSequence < 0 || b.PreviousSequence >= b.Sequence:
		return nil, nil, bad("Bundle sequence numbers are invalid.")
	case b.SigningKeyID == "" || len(b.SigningKeyID) > 128:
		return nil, nil, bad("The signing key identifier is invalid.")
	case !semver.Valid(b.MinimumCoreVersion):
		return nil, nil, bad("minimum_core_version is not a semantic version.")
	case b.Integrity.Algorithm != "sha256" || len(b.Integrity.Digest) != 64:
		return nil, nil, bad("The integrity block is invalid.")
	}
	return &b, doc, nil
}

// validatePolicy checks the semantic limits of the policy body.
func validatePolicy(b *Bundle) error {
	inv := func(msg string) error { return Rejection(errs.PolicyInvalid, ReasonInvalidPolicy, msg) }
	f := b.Policy.Freshness
	if f.MaximumOfflineDurationSeconds < MinOffline || f.MaximumOfflineDurationSeconds > MaxOffline {
		return inv("The maximum offline duration is outside the platform safeguards.")
	}
	if !afterBehaviors[f.BehaviorAfterExpiration] {
		return inv("behavior_after_expiration is not a known behavior.")
	}
	if len(b.Policy.StorageRestrictions) > 64 {
		return inv("The bundle exceeds the permitted number of storage restrictions.")
	}
	seenS := map[string]bool{}
	for _, s := range b.Policy.StorageRestrictions {
		if s.RestrictionID == "" || len(s.RestrictionID) > 256 || seenS[s.RestrictionID] || s.MaxTotalBytes < 1 || s.MaxTotalBytes > 1<<50 {
			return inv("Storage restrictions need a unique identifier and max_total_bytes between 1 and 2^50.")
		}
		seenS[s.RestrictionID] = true
	}
	if l := b.Policy.Lockdown; l != nil && (len(l.RuleText) > 2000 || len(l.Reason) > 1000) {
		return inv("The lockdown rule text or reason is too long.")
	}
	if len(b.Policy.AckRequirements) > 1024 || len(b.ResourcePayloads) > 4096 {
		return inv("The bundle exceeds the permitted number of entries.")
	}
	seen := map[string]bool{}
	for _, r := range b.Policy.AckRequirements {
		switch {
		case r.RequirementID == "" || len(r.RequirementID) > 256 || seen[r.RequirementID]:
			return inv("Acknowledgment requirement identifiers must be unique and 1-256 bytes.")
		case r.Title == "" || len(r.Title) > 512:
			return inv("Acknowledgment requirement titles must be 1-512 bytes.")
		case r.ValidForSecs < 0 || r.ValidForSecs > 10*365*24*3600:
			return inv("valid_for_seconds is out of range.")
		case r.ResourceID != nil && !ids.IsUUID(*r.ResourceID), r.RevisionID != nil && !ids.IsUUID(*r.RevisionID):
			return inv("Requirement resource and revision identifiers must be UUIDs.")
		}
		seen[r.RequirementID] = true
	}
	for _, p := range b.ResourcePayloads {
		if !ids.IsUUID(p.ResourceID) || len(p.SHA256) != 64 || p.Size < 0 {
			return inv("A declared resource payload is invalid.")
		}
	}
	if len(b.Policy.MandatoryResources) > 1024 || len(b.Policy.ResourceRestrictions) > 1024 {
		return inv("The bundle exceeds the permitted number of entries.")
	}
	mandated := map[string]bool{}
	for _, m := range b.Policy.MandatoryResources {
		if !ids.IsUUID(m.ResourceID) || (m.RevisionID != nil && !ids.IsUUID(*m.RevisionID)) || mandated[m.ResourceID] {
			return inv("Mandatory resources must be unique UUIDs with an optional UUID revision.")
		}
		mandated[m.ResourceID] = true
	}
	seenR := map[string]bool{}
	for _, r := range b.Policy.ResourceRestrictions {
		switch {
		case r.RestrictionID == "" || len(r.RestrictionID) > 256 || seenR[r.RestrictionID]:
			return inv("Restriction identifiers must be unique and 1-256 bytes.")
		case len(r.ResourceIDs) == 0 && len(r.ResourceTypes) == 0:
			return inv("A restriction must name resources or resource types.")
		case len(r.ResourceIDs) > 1024 || len(r.ResourceTypes) > 64 || len(r.Authorities) > 3:
			return inv("A restriction exceeds the permitted number of entries.")
		}
		for _, id := range r.ResourceIDs {
			if !ids.IsUUID(id) || mandated[id] {
				return inv("Restricted resource identifiers must be UUIDs and cannot also be mandatory.")
			}
		}
		for _, t := range r.ResourceTypes {
			if t == "" || len(t) > 64 {
				return inv("Restricted resource types must be 1-64 bytes.")
			}
		}
		for _, a := range r.Authorities {
			if !restrictable[a] {
				return inv("A restriction can only target local_user, imported or untrusted authority.")
			}
		}
		seenR[r.RestrictionID] = true
	}
	return nil
}
