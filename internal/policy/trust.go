package policy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Key roles. Recovery keys are `organization_policy` trust anchors marked
// with this publisher value, because the anchor-kind constraint is fixed by
// the schema and a recovery key is still an organization policy key.
// Package keys are `package_publisher` anchors: they sign organization
// packages (R-25), never policy, and are managed by policy keys only.
const (
	RolePolicy   = "policy"
	RoleRecovery = "recovery"
	RolePackage  = "package"
)

// Trust update actions (§12.6).
const (
	ActionAdd    = "add"
	ActionRetire = "retire"
	ActionRevoke = "revoke"
)

// TrustUpdate changes the organization's signing keys. It travels inside a
// signed bundle, so a replacement key is authorized by an existing trusted
// authority before Core accepts anything signed only by it.
type TrustUpdate struct {
	Action     string  `json:"action"`
	KeyID      string  `json:"key_id"`
	Role       string  `json:"role"`
	PublicKey  string  `json:"public_key"`
	ValidFrom  string  `json:"valid_from"`
	ValidUntil *string `json:"valid_until"`
}

// RoleOf returns the role of an anchor.
func RoleOf(a *storage.TrustAnchor) string {
	if a.Kind == "package_publisher" {
		return RolePackage
	}
	if a.PublisherID != nil && *a.PublisherID == RoleRecovery {
		return RoleRecovery
	}
	return RolePolicy
}

func invalidTrust(msg string) error { return Rejection(errs.PolicyInvalid, ReasonTrustUpdate, msg) }

// validateTrustUpdateShape checks an update without reference to stored state.
func validateTrustUpdateShape(u TrustUpdate) error {
	if u.KeyID == "" || len(u.KeyID) > 128 || (u.Role != RolePolicy && u.Role != RoleRecovery && u.Role != RolePackage) {
		return invalidTrust("A trust update needs a key identifier and a role of policy, recovery or package.")
	}
	switch u.Action {
	case ActionAdd:
		pub, err := base64.StdEncoding.DecodeString(u.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return invalidTrust("An added key must be a base64 Ed25519 public key.")
		}
		if _, err := clock.ParseStrict(u.ValidFrom); err != nil {
			return invalidTrust("An added key needs a valid_from timestamp.")
		}
		if u.ValidUntil != nil {
			until, err := clock.ParseStrict(*u.ValidUntil)
			from, _ := clock.ParseStrict(u.ValidFrom)
			if err != nil || !until.After(from) {
				return invalidTrust("valid_until must be after valid_from.")
			}
		}
	case ActionRetire, ActionRevoke:
	default:
		return invalidTrust("A trust update action must be add, retire or revoke.")
	}
	return nil
}

// plannedUpdate is a verified trust update ready to apply.
type plannedUpdate struct {
	TrustUpdate
	anchorID string // existing anchor for retire/revoke
}

// planTrustUpdates validates the bundle's trust updates against the stored
// anchors and simulates the result. Rules:
//   - a primary (policy) key can change policy keys only; recovery keys are
//     changed only by a recovery key, so a compromised primary cannot remove
//     the way back;
//   - package publisher keys (R-25) are changed by policy keys only: they
//     sign packages, never policy, and a recovery key has no business over
//     them;
//   - key identifiers are never reused;
//   - revocation is final and retirement cannot resurrect a revoked key;
//   - after the update at least one policy key must remain usable, or the
//     organization would lock itself out.
func planTrustUpdates(ctx context.Context, q storage.Q, b *Bundle, signerRole string, now time.Time) ([]plannedUpdate, error) {
	if len(b.TrustUpdates) == 0 {
		return nil, nil
	}
	if len(b.TrustUpdates) > 16 {
		return nil, invalidTrust("A bundle may carry at most 16 trust updates.")
	}
	all, err := q.ListTrustAnchors(ctx)
	if err != nil {
		return nil, err
	}
	byKey := map[string]*storage.TrustAnchor{}
	for i := range all {
		a := &all[i]
		if (a.Kind == "organization_policy" || a.Kind == "package_publisher") && a.OrganizationID != nil && *a.OrganizationID == b.TenantID {
			byKey[a.KeyID] = a
		}
	}
	status := map[string]string{}
	role := map[string]string{}
	for k, a := range byKey {
		status[k], role[k] = a.Status, RoleOf(a)
	}
	var plan []plannedUpdate
	seen := map[string]bool{}
	for _, u := range b.TrustUpdates {
		if err := validateTrustUpdateShape(u); err != nil {
			return nil, err
		}
		if seen[u.KeyID] {
			return nil, invalidTrust("A key may appear in a bundle's trust updates only once.")
		}
		seen[u.KeyID] = true
		if u.Role == RoleRecovery && signerRole != RoleRecovery {
			return nil, invalidTrust("Only a recovery key can change recovery keys.")
		}
		if u.Role == RolePackage && signerRole != RolePolicy {
			return nil, invalidTrust("Only a policy key can manage package publisher keys.")
		}
		a, exists := byKey[u.KeyID]
		p := plannedUpdate{TrustUpdate: u}
		switch u.Action {
		case ActionAdd:
			if exists {
				return nil, invalidTrust("A key identifier is never reused.")
			}
			status[u.KeyID], role[u.KeyID] = "active", u.Role
		default:
			if !exists || role[u.KeyID] != u.Role {
				return nil, invalidTrust("The key to retire or revoke is not a known key of that role.")
			}
			if status[u.KeyID] == "revoked" || (u.Action == ActionRetire && status[u.KeyID] != "active") {
				return nil, invalidTrust("The key is already retired or revoked.")
			}
			p.anchorID = a.ID
			if u.Action == ActionRevoke {
				status[u.KeyID] = "revoked"
			} else {
				status[u.KeyID] = "retired"
			}
		}
		plan = append(plan, p)
	}
	usable := 0
	for k, s := range status {
		if s != "active" || role[k] != RolePolicy {
			continue
		}
		if a := byKey[k]; a != nil && a.ValidUntil != nil {
			if until, err := clock.ParseStrict(*a.ValidUntil); err != nil || !now.Before(until) {
				continue
			}
		}
		usable++
	}
	if usable == 0 {
		return nil, invalidTrust("The update would leave the organization with no usable policy signing key.")
	}
	return plan, nil
}

// applyTrustUpdates writes a verified plan inside the activation transaction.
func applyTrustUpdates(ctx context.Context, tx *storage.Tx, b *Bundle, plan []plannedUpdate) error {
	org := b.TenantID
	for _, p := range plan {
		switch p.Action {
		case ActionAdd:
			pub, _ := base64.StdEncoding.DecodeString(p.PublicKey)
			kind := "organization_policy"
			if p.Role == RolePackage {
				kind = "package_publisher"
			}
			a := &storage.TrustAnchor{ID: ids.New(), OrganizationID: &org, Kind: kind, KeyID: p.KeyID, Algorithm: "Ed25519",
				PublicKey: pub, Status: "active", ValidFrom: p.ValidFrom, ValidUntil: p.ValidUntil, IntroducedBy: &b.SigningKeyID}
			if p.Role == RoleRecovery {
				r := RoleRecovery
				a.PublisherID = &r
			}
			if err := tx.InsertTrustAnchor(ctx, a); err != nil {
				return err
			}
		case ActionRetire:
			if err := tx.SetTrustAnchorStatus(ctx, p.anchorID, "retired"); err != nil {
				return err
			}
		case ActionRevoke:
			if err := tx.SetTrustAnchorStatus(ctx, p.anchorID, "revoked"); err != nil {
				return err
			}
		}
	}
	return nil
}

// sameEnforceable reports whether two bundles carry identical policy: a
// recovery key may change trust but never policy.
func sameEnforceable(a, b *Bundle) bool {
	enc := func(x *Bundle) []byte {
		out, err := canonjson.Marshal(map[string]any{"scope": x.Scope, "policy": x.Policy, "payloads": x.ResourcePayloads,
			"minimum_core_version": x.MinimumCoreVersion, "expires_at": x.ExpiresAt})
		if err != nil {
			return nil
		}
		return out
	}
	ea, eb := enc(a), enc(b)
	return ea != nil && bytes.Equal(ea, eb)
}

// recordProtectedSequence advances the protected anti-rollback value outside
// the database (DB A12), so a restore can never silently roll policy back. It
// is a var so tests can inject it.
var recordProtectedSequence = func(dataDir string, seq int64) error {
	cur := int64(0)
	if b, err := os.ReadFile(filepath.Join(dataDir, "protected-state.json")); err == nil {
		var v struct {
			AntiRollback int64 `json:"anti_rollback_sequence"`
		}
		_ = json.Unmarshal(b, &v)
		cur = v.AntiRollback
	}
	if seq <= cur {
		return nil
	}
	tmp := filepath.Join(dataDir, "protected-state.json.tmp")
	if err := os.WriteFile(tmp, []byte(fmt.Sprintf(`{"anti_rollback_sequence":%d}`+"\n", seq)), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dataDir, "protected-state.json"))
}
