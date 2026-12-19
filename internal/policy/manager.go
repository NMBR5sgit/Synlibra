package policy

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/semver"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Audit event types.
const (
	EventActivated = "policy.activated"
	EventRejected  = "policy.rejected"
	EventRefreshed = "policy.freshness_confirmed"
)

// Manager verifies and activates policy bundles for one machine.
type Manager struct {
	DB          *storage.DB
	MachineID   string
	CoreVersion string
	// ProtectedDir, when set, receives the committed policy sequence in
	// protected state outside the database (DB A12 anti-rollback), so a
	// restore can never silently roll policy back.
	ProtectedDir string
	// RecordProtected, when set, records a committed policy sequence into
	// ProtectedDir (tests inject it; default writes the file).
	RecordProtected func(dir string, seq int64) error
}

// Verified is a bundle that passed every check.
type Verified struct {
	Bundle    *Bundle
	Digest    string
	Canonical []byte
	Signature []byte
	// Idempotent is true for an exact retransmission of the active bundle.
	Idempotent bool
	updates    []plannedUpdate
}

// Outcome describes a successful Apply.
type Outcome struct {
	BundleID          string `json:"bundle_id"`
	Sequence          int64  `json:"sequence"`
	PolicyGeneration  int64  `json:"policy_generation"`
	FreshnessDeadline string `json:"freshness_deadline"`
	Idempotent        bool   `json:"idempotent"`
}

func (m *Manager) now() time.Time { return m.DB.Clock().Now() }

// Verify runs every check of §12.5 and §12.7 stages 2-6 against the stored
// enrollment and trust state. It changes nothing.
func (m *Manager) Verify(ctx context.Context, q storage.Q, raw []byte, signature string, now time.Time) (*Verified, error) {
	b, doc, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	// Integrity: the digest is recomputed, never trusted.
	digest, _, err := Digest(doc)
	if err != nil {
		return nil, Rejection(errs.PolicyInvalid, ReasonBadFormat, "The policy bundle cannot be canonicalized.")
	}
	if digest != b.Integrity.Digest {
		return nil, Rejection(errs.PolicyInvalidSignature, ReasonDigestMismatch, "The policy bundle digest does not match its content.")
	}
	// Enrollment and tenant: a bundle for another organization never applies.
	st, err := q.GetPolicyState(ctx)
	if err != nil {
		return nil, err
	}
	if st.OrganizationID == nil {
		return nil, Rejection(errs.PolicyNotEnrolled, ReasonNotEnrolled, "This installation is not enrolled in an organization.")
	}
	if *st.OrganizationID != b.TenantID {
		return nil, Rejection(errs.PolicyScopeMismatch, ReasonTenantMismatch, "The policy bundle belongs to another organization.")
	}
	// Signer authority: an organization policy anchor, active, valid at the
	// issue time. A cryptographically valid signature from any other key
	// establishes nothing (§12.5).
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, Rejection(errs.PolicyInvalidSignature, ReasonBadSignature, "The policy signature is not a valid Ed25519 signature.")
	}
	issued, err := clock.ParseStrict(b.IssuedAt)
	if err != nil {
		return nil, Rejection(errs.PolicyInvalid, ReasonBadFormat, "issued_at is not a valid UTC timestamp.")
	}
	anchors, err := q.TrustAnchorsByKey(ctx, b.SigningKeyID)
	if err != nil {
		return nil, err
	}
	var anchor *storage.TrustAnchor
	for i := range anchors {
		a := &anchors[i]
		if a.Kind == "organization_policy" && a.OrganizationID != nil && *a.OrganizationID == b.TenantID {
			anchor = a
		}
	}
	switch {
	case anchor == nil:
		return nil, Rejection(errs.PolicyInvalidSignature, ReasonKeyUntrusted, "The signing key is not trusted for this organization.")
	case anchor.Status == "revoked":
		return nil, Rejection(errs.PolicyInvalidSignature, ReasonKeyRevoked, "The signing key has been revoked.")
	case anchor.Status != "active":
		return nil, Rejection(errs.PolicyInvalidSignature, ReasonKeyRetired, "The signing key is not active.")
	}
	if from, err := clock.ParseStrict(anchor.ValidFrom); err != nil || issued.Before(from) {
		return nil, Rejection(errs.PolicyInvalidSignature, ReasonKeyNotValid, "The signing key was not valid when the bundle was issued.")
	}
	if anchor.ValidUntil != nil {
		if until, err := clock.ParseStrict(*anchor.ValidUntil); err != nil || issued.After(until) || !now.Before(until) {
			return nil, Rejection(errs.PolicyInvalidSignature, ReasonKeyNotValid, "The signing key is no longer valid.")
		}
	}
	if !ed25519.Verify(ed25519.PublicKey(anchor.PublicKey), SigningInput(b.TenantID, b.Sequence, digest), sig) {
		return nil, Rejection(errs.PolicyInvalidSignature, ReasonBadSignature, "The policy signature does not verify.")
	}
	// Sequence: never backward, no gaps (§12.3). An exact retransmission of
	// the active bundle is safe and changes nothing.
	// The stored form keeps the digest, so it re-parses and re-verifies.
	canon, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, Rejection(errs.PolicyInvalid, ReasonBadFormat, "The policy bundle cannot be canonicalized.")
	}
	v := &Verified{Bundle: b, Digest: digest, Canonical: canon, Signature: sig}
	if b.Sequence <= st.ActiveSequence {
		prev, err := q.GetPolicyBundleBySequence(ctx, b.TenantID, b.Sequence)
		if err != nil {
			return nil, err
		}
		if prev != nil && prev.BundleHash == digest && b.Sequence == st.ActiveSequence {
			v.Idempotent = true
			return v, nil
		}
		return nil, Rejection(errs.PolicyRollbackRejected, ReasonRollback, "The policy sequence is not newer than the active sequence.")
	}
	if b.PreviousSequence != st.ActiveSequence {
		return nil, Rejection(errs.PolicyInvalid, ReasonSequenceGap, "The policy sequence does not follow the active sequence.")
	}
	// Scope: a bundle addressed to other machines is not applied here.
	if len(b.Scope.MachineIDs) > 0 && !contains(b.Scope.MachineIDs, m.MachineID) {
		return nil, Rejection(errs.PolicyScopeMismatch, ReasonScope, "The policy bundle is not addressed to this machine.")
	}
	// Compatibility and effective time.
	if cv, err := semver.Parse(m.CoreVersion); err != nil {
		return nil, Rejection(errs.PolicyInvalid, ReasonIncompatible, "This Core version cannot be compared with the bundle requirement.")
	} else if min, _ := semver.Parse(b.MinimumCoreVersion); semver.Compare(cv, min) < 0 {
		return nil, Rejection(errs.PolicyInvalid, ReasonIncompatible, "This Core version is older than the bundle requires.")
	}
	nb, err := clock.ParseStrict(b.NotBefore)
	if err != nil {
		return nil, Rejection(errs.PolicyInvalid, ReasonBadFormat, "not_before is not a valid UTC timestamp.")
	}
	if now.Before(nb) {
		return nil, Rejection(errs.PolicyInvalid, ReasonNotYet, "The policy bundle is not yet in effect.")
	}
	if b.ExpiresAt != nil {
		if exp, err := clock.ParseStrict(*b.ExpiresAt); err != nil || !now.Before(exp) {
			return nil, Rejection(errs.PolicyStale, ReasonExpired, "The policy bundle has expired.")
		}
	}
	if err := validatePolicy(b); err != nil {
		return nil, err
	}
	// Trust updates, and the limits on what a recovery key may do (§12.6).
	signerRole := RoleOf(anchor)
	if signerRole == RoleRecovery {
		if len(b.TrustUpdates) == 0 {
			return nil, Rejection(errs.PolicyInvalid, ReasonRecoveryScope, "A recovery key can sign only bundles that change trust.")
		}
		active, err := q.ActivePolicyBundle(ctx)
		if err != nil {
			return nil, err
		}
		var prev *Bundle
		if active != nil {
			prev, _, _ = Parse([]byte(active.ManifestJSON))
		}
		if prev == nil || !sameEnforceable(prev, b) {
			return nil, Rejection(errs.PolicyInvalid, ReasonRecoveryScope, "A recovery key cannot change policy, only trust.")
		}
	}
	updates, err := planTrustUpdates(ctx, q, b, signerRole, now)
	if err != nil {
		return nil, err
	}
	v.updates = updates
	return v, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Apply verifies a bundle and activates it atomically (§12.7). Verification
// and activation share one transaction, so the sequence check cannot race
// another bundle. A rejection leaves the active policy untouched and is
// audited without ever occupying a sequence slot. Delivery is not activation:
// only a nil error means the bundle is active.
func (m *Manager) Apply(ctx context.Context, raw []byte, signature string) (*Outcome, error) {
	var out *Outcome
	err := m.DB.WithTx(ctx, func(tx *storage.Tx) error {
		now := tx.Now()
		v, err := m.Verify(ctx, tx.Q, raw, signature, now)
		if err != nil {
			return err
		}
		st, err := tx.Q.GetPolicyState(ctx)
		if err != nil {
			return err
		}
		b := v.Bundle
		if v.Idempotent {
			out = &Outcome{BundleID: b.ID, Sequence: b.Sequence, PolicyGeneration: st.PolicyGeneration, Idempotent: true}
			if st.FreshnessDeadline != nil {
				out.FreshnessDeadline = *st.FreshnessDeadline
			}
			return nil
		}
		verifiedAt := clock.Format(now)
		deadline := clock.Format(now.Add(time.Duration(b.Policy.Freshness.MaximumOfflineDurationSeconds) * time.Second))
		pb := &storage.PolicyBundle{ID: b.ID, OrganizationID: b.TenantID, Sequence: b.Sequence, SchemaVersion: b.FormatVersion, IssuedAt: b.IssuedAt,
			VerifiedAt: &verifiedAt, SigningKeyID: b.SigningKeyID, ManifestJSON: string(v.Canonical), Signature: v.Signature, BundleHash: v.Digest, Status: "verified"}
		if err := tx.InsertPolicyBundle(ctx, pb); err != nil {
			return err
		}
		if err := applyTrustUpdates(ctx, tx, b, v.updates); err != nil {
			return err
		}
		if err := tx.SupersedeActiveBundles(ctx, b.ID); err != nil {
			return err
		}
		if err := tx.SetPolicyBundleStatus(ctx, b.ID, "active"); err != nil {
			return err
		}
		gen := st.PolicyGeneration + 1
		if err := tx.PutPolicyState(ctx, &storage.PolicyState{OrganizationID: st.OrganizationID, ActiveBundleID: &b.ID, ActiveSequence: b.Sequence,
			PolicyGeneration: gen, LastVerifiedAt: &verifiedAt, FreshnessDeadline: &deadline}); err != nil {
			return err
		}
		if err := tx.UpdateMachinePolicy(ctx, m.MachineID, b.Sequence, verifiedAt); err != nil {
			return err
		}
		tt := "policy_bundle"
		if err := tx.AppendAudit(ctx, &storage.AuditEvent{ID: ids.New(), MachineID: &m.MachineID, EventType: EventActivated, TargetType: &tt, TargetID: &b.ID,
			Result: "success", Details: map[string]any{"sequence": b.Sequence, "policy_generation": gen, "digest": v.Digest, "signing_key_id": b.SigningKeyID, "trust_updates": len(v.updates)}}); err != nil {
			return err
		}
		// The anti-rollback value is committed with the bundle. A failure here
		// is not swallowed: the protected state must never fall behind.
		if m.ProtectedDir != "" {
			rec := m.RecordProtected
			if rec == nil {
				rec = recordProtectedSequence
			}
			if err := rec(m.ProtectedDir, b.Sequence); err != nil {
				return err
			}
		}
		out = &Outcome{BundleID: b.ID, Sequence: b.Sequence, PolicyGeneration: gen, FreshnessDeadline: deadline}
		return nil
	})
	if err != nil {
		m.auditRejection(ctx, raw, err)
		return nil, err
	}
	return out, nil
}

// auditRejection records a refused bundle in its own transaction (the
// activation transaction has rolled back). Only identifiers and the stable
// reason are recorded, never bundle content.
func (m *Manager) auditRejection(ctx context.Context, raw []byte, cause error) {
	d := map[string]any{"code": string(errs.CodeOf(cause)), "reason": string(ReasonOf(cause))}
	var target *string
	if b, _, err := Parse(raw); err == nil {
		d["sequence"], d["signing_key_id"] = b.Sequence, b.SigningKeyID
		target = &b.ID
	}
	tt := "policy_bundle"
	_ = m.DB.WithTx(ctx, func(tx *storage.Tx) error {
		return tx.AppendAudit(ctx, &storage.AuditEvent{ID: ids.New(), MachineID: &m.MachineID, EventType: EventRejected, TargetType: &tt, TargetID: target,
			Result: "denied", Details: d})
	})
}

// ConfirmFresh extends the freshness deadline of the active policy after an
// authenticated synchronization confirmed that it is still the latest. It
// never changes the policy itself and refuses when nothing is active.
func (m *Manager) ConfirmFresh(ctx context.Context, activeSequence int64) (string, error) {
	var deadline string
	err := m.DB.WithTx(ctx, func(tx *storage.Tx) error {
		st, err := tx.Q.GetPolicyState(ctx)
		if err != nil {
			return err
		}
		if st.OrganizationID == nil || st.ActiveBundleID == nil || st.ActiveSequence != activeSequence {
			return errs.New(errs.PolicyStale, "The confirmed sequence is not the active policy sequence.")
		}
		pb, err := tx.Q.GetPolicyBundle(ctx, *st.ActiveBundleID)
		if err != nil || pb == nil {
			return errs.New(errs.PolicyInvalid, "The active policy bundle is missing.")
		}
		b, _, err := Parse([]byte(pb.ManifestJSON))
		if err != nil {
			return err
		}
		now := tx.Now()
		verifiedAt := clock.Format(now)
		deadline = clock.Format(now.Add(time.Duration(b.Policy.Freshness.MaximumOfflineDurationSeconds) * time.Second))
		st.LastVerifiedAt, st.FreshnessDeadline = &verifiedAt, &deadline
		if err := tx.PutPolicyState(ctx, st); err != nil {
			return err
		}
		tt := "policy_bundle"
		return tx.AppendAudit(ctx, &storage.AuditEvent{ID: ids.New(), MachineID: &m.MachineID, EventType: EventRefreshed, TargetType: &tt, TargetID: &b.ID,
			Result: "success", Details: map[string]any{"sequence": b.Sequence, "freshness_deadline": deadline}})
	})
	return deadline, err
}
