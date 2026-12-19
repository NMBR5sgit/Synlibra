// Package sync is Core's side of organization synchronization (Dashboard
// sync protocol, R-20): enrollment, policy retrieval, audit upload and
// heartbeat over outbound HTTPS only. Core verifies everything it receives;
// the organization service is never trusted to activate anything.
package sync

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/policy"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// EnvEnrollment is the environment variable that carries an invitation.
const EnvEnrollment = "SYNLIBRA_ORG_ENROLLMENT"

// PolicyKey is an organization policy signing key distributed out of band
// with the invitation. It is the trust bootstrap: later bundles are accepted
// only if signed by a key anchored here.
type PolicyKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	ValidFrom string `json:"valid_from"`
}

// Invite is the decoded enrollment invitation.
type Invite struct {
	InvitationID string      `json:"invitation_id"`
	TenantID     string      `json:"tenant_id"`
	SyncURL      string      `json:"sync_url"`
	Token        string      `json:"token"`
	ExpiresAt    string      `json:"expires_at"`
	PolicyKeys   []PolicyKey `json:"policy_keys"`
	// RecoveryKeys are independent keys that may rotate or revoke policy keys
	// (never change policy), for the case where a policy key is compromised.
	RecoveryKeys []PolicyKey `json:"recovery_keys"`
}

func bad(msg string) error { return errs.New(errs.SyncEnrollment, msg) }

// ValidateSyncURL accepts only absolute https URLs without credentials,
// query or fragment: Core never sends machine credentials over plaintext.
func ValidateSyncURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, bad("The synchronization address must be an https URL.")
	}
	return u, nil
}

// ParseInvite decodes and validates an invitation (base64url canonical JSON).
func ParseInvite(value string, now time.Time) (*Invite, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(value), "="))
	if err != nil || len(raw) == 0 || len(raw) > 64<<10 {
		return nil, bad("The enrollment invitation is not valid.")
	}
	var inv Invite
	if err := canonjson.Unmarshal(raw, &inv); err != nil {
		return nil, bad("The enrollment invitation is not valid.")
	}
	if !ids.IsUUID(inv.InvitationID) || !ids.IsUUID(inv.TenantID) || inv.Token == "" || len(inv.Token) > 4096 {
		return nil, bad("The enrollment invitation is incomplete.")
	}
	if _, err := ValidateSyncURL(inv.SyncURL); err != nil {
		return nil, err
	}
	exp, err := clock.ParseStrict(inv.ExpiresAt)
	if err != nil {
		return nil, bad("The enrollment invitation has no valid expiry.")
	}
	if !now.Before(exp) {
		return nil, bad("The enrollment invitation has expired.")
	}
	if len(inv.PolicyKeys) == 0 || len(inv.PolicyKeys) > 16 {
		return nil, bad("The enrollment invitation carries no organization policy key.")
	}
	if len(inv.RecoveryKeys) > 4 {
		return nil, bad("The enrollment invitation carries too many recovery keys.")
	}
	seen := map[string]bool{}
	for _, k := range append(append([]PolicyKey(nil), inv.PolicyKeys...), inv.RecoveryKeys...) {
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		_, verr := clock.ParseStrict(k.ValidFrom)
		if err != nil || len(pub) != ed25519.PublicKeySize || verr != nil || k.KeyID == "" || len(k.KeyID) > 128 || seen[k.KeyID] {
			return nil, bad("The enrollment invitation carries an invalid policy key.")
		}
		seen[k.KeyID] = true
	}
	return &inv, nil
}

// EncodeInvite serializes an invitation; organization tooling and tests use it.
func EncodeInvite(inv *Invite) (string, error) {
	b, err := canonjson.Marshal(inv)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Enrollment audit events.
const (
	EventEnrolled       = "enrollment.completed"
	EventEnrollRejected = "enrollment.rejected"
)

// Enroll completes enrollment: the organization service is asked to accept
// the machine, and only then are the organization's policy keys anchored and
// the installation marked as enrolled, in one transaction. Enrolling again
// into the same organization is idempotent; a different organization is
// refused, because moving a machine between organizations is an explicit,
// audited operation and not something an environment variable may do.
func Enroll(ctx context.Context, db *storage.DB, c *Client, machineID, coreVersion string, inv *Invite, credDir string) error {
	exp, _ := clock.ParseStrict(inv.ExpiresAt)
	if !db.Clock().Now().Before(exp) {
		return bad("The enrollment invitation has expired.")
	}
	st, err := db.Read().GetPolicyState(ctx)
	if err != nil {
		return err
	}
	if st.OrganizationID != nil && *st.OrganizationID != inv.TenantID {
		auditEnroll(ctx, db, machineID, EventEnrollRejected, "denied", map[string]any{"reason": "different_organization"})
		return bad("This installation is already enrolled in a different organization.")
	}
	key, err := LoadOrCreateMachineKey(credDir)
	if err != nil {
		return err
	}
	resp, err := c.Enroll(ctx, EnrollRequest{InvitationID: inv.InvitationID, Token: inv.Token, MachineID: machineID, CoreVersion: coreVersion,
		MachinePublicKey: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))})
	if err != nil {
		auditEnroll(ctx, db, machineID, EventEnrollRejected, "failed", map[string]any{"code": string(errs.CodeOf(err))})
		return err
	}
	var credExp *string
	if resp.CredentialExpiresAt != "" {
		if _, err := clock.ParseStrict(resp.CredentialExpiresAt); err != nil {
			return bad("The organization service answered with an invalid credential expiry.")
		}
		credExp = &resp.CredentialExpiresAt
	}
	if resp.TenantID != inv.TenantID || resp.Credential == "" {
		auditEnroll(ctx, db, machineID, EventEnrollRejected, "denied", map[string]any{"reason": "tenant_mismatch"})
		return bad("The organization service answered for a different organization.")
	}
	if err := SaveCredential(credDir, resp.Credential); err != nil {
		return err
	}
	return db.WithTx(ctx, func(tx *storage.Tx) error {
		org := inv.TenantID
		type keyRole struct {
			PolicyKey
			role string
		}
		var keys []keyRole
		for _, k := range inv.PolicyKeys {
			keys = append(keys, keyRole{k, policy.RolePolicy})
		}
		for _, k := range inv.RecoveryKeys {
			keys = append(keys, keyRole{k, policy.RoleRecovery})
		}
		for _, k := range keys {
			anchors, err := tx.Q.TrustAnchorsByKey(ctx, k.KeyID)
			if err != nil {
				return err
			}
			have := false
			for _, a := range anchors {
				have = have || (a.Kind == "organization_policy" && a.OrganizationID != nil && *a.OrganizationID == org)
			}
			if have {
				continue
			}
			pub, _ := base64.StdEncoding.DecodeString(k.PublicKey)
			a := &storage.TrustAnchor{ID: ids.New(), OrganizationID: &org, Kind: "organization_policy", KeyID: k.KeyID,
				Algorithm: "Ed25519", PublicKey: pub, Status: "active", ValidFrom: k.ValidFrom}
			if k.role == policy.RoleRecovery {
				rr := policy.RoleRecovery
				a.PublisherID = &rr
			}
			if err := tx.InsertTrustAnchor(ctx, a); err != nil {
				return err
			}
		}
		cur, err := tx.Q.GetPolicyState(ctx)
		if err != nil {
			return err
		}
		if cur.OrganizationID == nil {
			cur.OrganizationID = &org
			if err := tx.PutPolicyState(ctx, cur); err != nil {
				return err
			}
		}
		inID := inv.InvitationID
		if err := tx.UpdateMachineEnrollment(ctx, machineID, "active", &org, &inID); err != nil {
			return err
		}
		ss, err := tx.Q.GetSyncState(ctx)
		if err != nil {
			return err
		}
		u := inv.SyncURL
		ss.SyncURL = &u
		ss.CredentialExpiresAt = credExp
		if resp.SubscriptionState != "" {
			ss.SubscriptionState = resp.SubscriptionState
		}
		if err := tx.PutSyncState(ctx, ss); err != nil {
			return err
		}
		tt := "organization"
		return tx.AppendAudit(ctx, &storage.AuditEvent{ID: ids.New(), MachineID: &machineID, EventType: EventEnrolled, TargetType: &tt, TargetID: &org,
			Result: "success", Details: map[string]any{"invitation_id": inv.InvitationID, "policy_keys": len(inv.PolicyKeys), "recovery_keys": len(inv.RecoveryKeys)}})
	})
}

func auditEnroll(ctx context.Context, db *storage.DB, machineID, event, result string, d map[string]any) {
	_ = db.WithTx(ctx, func(tx *storage.Tx) error {
		return tx.AppendAudit(ctx, &storage.AuditEvent{ID: ids.New(), MachineID: &machineID, EventType: event, Result: result, Details: d})
	})
}

const credentialFile = "machine-credential"

// SaveCredential stores the machine credential with owner-only permissions.
func SaveCredential(dir, cred string) error {
	fail := func(err error) error {
		return errs.Wrap(errs.DBIOFailure, "The machine credential cannot be stored.", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail(err)
	}
	p := filepath.Join(dir, credentialFile)
	if err := os.WriteFile(p+".tmp", []byte(cred), 0o600); err != nil {
		return fail(err)
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		return fail(err)
	}
	return nil
}

// LoadCredential reads the machine credential ("" when none).
func LoadCredential(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, credentialFile))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", errs.Wrap(errs.DBIOFailure, "The machine credential cannot be read.", err)
	}
	return strings.TrimSpace(string(b)), nil
}
