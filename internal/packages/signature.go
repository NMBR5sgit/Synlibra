package packages

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Signature envelope identity (RPS §11).
const (
	SignatureFormat  = "synlibra.signature"
	SignatureVersion = "1.0.0"
	AlgorithmEd25519 = "Ed25519"
)

// Signature verification and trust outcomes (RPS §11.1). OutcomeUnknownKey
// is an extension (R-16): the signing key is not registered locally, so the
// signature cannot be checked and gives no trust, exactly like unsigned.
const (
	OutcomeUnsigned       = "unsigned"
	OutcomeUnknownKey     = "unknown_key"
	OutcomeValidUntrusted = "valid_untrusted"
	OutcomeTrusted        = "trusted"
	OutcomeInvalid        = "invalid"
	OutcomeRevoked        = "revoked"
	OutcomeExpired        = "expired"
)

// EnvelopeKeys is the closed, all-required property set of the signature
// envelope schema (RPS §17.3).
var EnvelopeKeys = []string{"format", "format_version", "algorithm", "key_id", "signed_object", "manifest_digest", "signature"}

// Envelope is a manifest.sig document.
type Envelope struct {
	Format         string `json:"format"`
	FormatVersion  string `json:"format_version"`
	Algorithm      string `json:"algorithm"`
	KeyID          string `json:"key_id"`
	SignedObject   string `json:"signed_object"`
	ManifestDigest string `json:"manifest_digest"`
	Signature      string `json:"signature"`
}

// ParseEnvelope validates a signature envelope (RPS §17.3). Unknown
// algorithms are rejected.
func ParseEnvelope(b []byte, manifestDigest string) (*Envelope, []byte, error) {
	raw, err := canonjson.Decode(b, 8)
	if err != nil {
		return nil, nil, invalid(CheckSignature, SignatureName, "signature is not strict JSON")
	}
	m, err := closed(raw, "$sig", EnvelopeKeys, nil)
	if err != nil {
		return nil, nil, invalid(CheckSignature, SignatureName, "signature envelope has missing or unknown properties")
	}
	e := &Envelope{}
	e.Format, _ = m["format"].(string)
	e.FormatVersion, _ = m["format_version"].(string)
	e.Algorithm, _ = m["algorithm"].(string)
	e.KeyID, _ = m["key_id"].(string)
	e.SignedObject, _ = m["signed_object"].(string)
	e.ManifestDigest, _ = m["manifest_digest"].(string)
	e.Signature, _ = m["signature"].(string)
	switch {
	case e.Format != SignatureFormat || e.FormatVersion != SignatureVersion:
		return nil, nil, invalid(CheckSignature, SignatureName, "unsupported signature format")
	case e.Algorithm != AlgorithmEd25519:
		return nil, nil, invalid(CheckSignature, SignatureName, "unsupported signature algorithm")
	case e.SignedObject != ManifestName:
		return nil, nil, invalid(CheckSignature, SignatureName, "signed_object must be manifest.json")
	case len([]rune(e.KeyID)) < 1 || len([]rune(e.KeyID)) > 256:
		return nil, nil, invalid(CheckSignature, SignatureName, "key_id must be 1 to 256 characters")
	case e.ManifestDigest != manifestDigest:
		return nil, nil, invalid(CheckSignature, SignatureName, "signature manifest_digest does not match the manifest")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(e.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, invalid(CheckSignature, SignatureName, "signature is not a base64 Ed25519 signature")
	}
	return e, sig, nil
}

// SigningInput returns the bytes that are signed: the RFC 8785 form of the
// complete manifest including manifest_digest (RPS §10.4).
func SigningInput(manifest map[string]any) ([]byte, error) { return canonjson.Marshal(manifest) }

// Signer signs packages with a local publisher key.
type Signer struct {
	KeyID         string
	PublisherID   string
	PublisherName string
	Key           ed25519.PrivateKey
}

// Sign returns the manifest.sig bytes for a manifest.
func (s *Signer) Sign(manifest map[string]any, digest string) ([]byte, error) {
	in, err := SigningInput(manifest)
	if err != nil {
		return nil, err
	}
	env := Envelope{Format: SignatureFormat, FormatVersion: SignatureVersion, Algorithm: AlgorithmEd25519, KeyID: s.KeyID,
		SignedObject: ManifestName, ManifestDigest: digest, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(s.Key, in))}
	return canonjson.Marshal(map[string]any{"format": env.Format, "format_version": env.FormatVersion, "algorithm": env.Algorithm,
		"key_id": env.KeyID, "signed_object": env.SignedObject, "manifest_digest": env.ManifestDigest, "signature": env.Signature})
}

// Trust is the signature and trust evaluation result.
type Trust struct {
	Result string  `json:"result"`
	KeyID  *string `json:"key_id"`
	// TrustLevel is the resource trust level imported content receives.
	TrustLevel string `json:"trust_level"`
	// AnchorID identifies the anchor that established trust.
	AnchorID *string `json:"anchor_id"`
}

// Rejected reports outcomes that block import.
func (t Trust) Rejected() bool {
	return t.Result == OutcomeInvalid || t.Result == OutcomeRevoked || t.Result == OutcomeExpired
}

// EvaluateTrust verifies a package signature against the registered trust
// anchors and decides trust (RPS §11.1). A key never establishes its own
// authority: only anchors created by a local trust decision (CLI) or by
// verified organizational policy count. orgID is the verified enrolled
// organization (nil when standalone).
func EvaluateTrust(ctx context.Context, q storage.Q, a *Archive, m *Manifest, tree map[string]any, orgID *string, now time.Time) (Trust, error) {
	if a.Signature == nil {
		return Trust{Result: OutcomeUnsigned, TrustLevel: "untrusted"}, nil
	}
	env, sig, err := ParseEnvelope(a.Signature, m.ManifestDigest)
	if err != nil {
		return Trust{}, err
	}
	in, err := SigningInput(tree)
	if err != nil {
		return Trust{}, invalid(CheckSignature, ManifestName, "manifest cannot be canonicalized")
	}
	anchors, err := q.TrustAnchorsByKey(ctx, env.KeyID)
	if err != nil {
		return Trust{}, err
	}
	kid := env.KeyID
	t := Trust{KeyID: &kid, TrustLevel: "untrusted"}
	if len(anchors) == 0 {
		t.Result = OutcomeUnknownKey
		return t, nil
	}
	var verified []storage.TrustAnchor
	for _, an := range anchors {
		if an.Algorithm == AlgorithmEd25519 && len(an.PublicKey) == ed25519.PublicKeySize && ed25519.Verify(an.PublicKey, in, sig) {
			verified = append(verified, an)
		}
	}
	if len(verified) == 0 {
		t.Result = OutcomeInvalid
		return t, nil
	}
	for _, an := range verified {
		if an.Status == "revoked" {
			t.Result = OutcomeRevoked
			return t, nil
		}
	}
	t.Result = OutcomeValidUntrusted
	expired := false
	for _, an := range verified {
		an := an
		// Organization policy keys sign policy, not packages; organizational
		// anchors apply only to the verified enrolled organization; a
		// publisher-bound anchor applies only to that publisher.
		if an.Kind == "organization_policy" {
			continue
		}
		if an.OrganizationID != nil && (orgID == nil || *an.OrganizationID != *orgID) {
			continue
		}
		if an.PublisherID != nil && *an.PublisherID != m.Package.Publisher.ID {
			continue
		}
		if an.Status == "pending" {
			continue
		}
		from, err1 := clock.Parse(an.ValidFrom)
		inWindow := err1 == nil && !now.Before(from)
		if an.ValidUntil != nil {
			until, err2 := clock.Parse(*an.ValidUntil)
			inWindow = inWindow && err2 == nil && now.Before(until)
		}
		if an.Status == "retired" || !inWindow {
			expired = true
			continue
		}
		t.Result, t.AnchorID = OutcomeTrusted, &an.ID
		t.TrustLevel = "locally_trusted"
		if an.OrganizationID != nil {
			t.TrustLevel = "organization_trusted"
			return t, nil
		}
	}
	if t.Result != OutcomeTrusted && expired {
		t.Result = OutcomeExpired
	}
	return t, nil
}
