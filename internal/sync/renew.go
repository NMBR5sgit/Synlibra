package sync

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// RenewWindow is how long before expiry a credential is renewed.
const RenewWindow = 15 * time.Minute

// RenewDomain separates renewal proofs from every other signature.
const RenewDomain = "synlibra-credential-renew/1"

// Credential audit events.
const (
	EventCredentialRenewed       = "credential.renewed"
	EventCredentialRenewFailed   = "credential.renewal_failed"
	EventCredentialUnrecoverable = "credential.unrecoverable"
)

const machineKeyFile = "machine-key"

// LoadMachineKey reads the machine's Ed25519 key (nil when none exists).
func LoadMachineKey(dir string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(filepath.Join(dir, machineKeyFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, errs.Wrap(errs.DBIOFailure, "The machine key cannot be read.", err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errs.New(errs.DBIOFailure, "The machine key file is damaged.")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadOrCreateMachineKey returns the machine key, creating it (owner-only,
// atomic) on first use. The key never leaves the machine; only its public
// half is sent to the organization at enrollment.
func LoadOrCreateMachineKey(dir string) (ed25519.PrivateKey, error) {
	if k, err := LoadMachineKey(dir); k != nil || err != nil {
		return k, err
	}
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errs.Wrap(errs.SystemInternal, "A machine key cannot be generated.", err)
	}
	fail := func(err error) error { return errs.Wrap(errs.DBIOFailure, "The machine key cannot be stored.", err) }
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fail(err)
	}
	p := filepath.Join(dir, machineKeyFile)
	if err := os.WriteFile(p+".tmp", []byte(base64.StdEncoding.EncodeToString(k.Seed())), 0o600); err != nil {
		return nil, fail(err)
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		return nil, fail(err)
	}
	return k, nil
}

// RenewRequest is the /sync/v1/credentials/renew body. The signature proves
// possession of the enrolled machine key; a copied credential alone cannot
// renew (§10).
type RenewRequest struct {
	MachineID string `json:"machine_id"`
	IssuedAt  string `json:"issued_at"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}

// RenewResponse carries the new credential.
type RenewResponse struct {
	Credential string `json:"credential"`
	ExpiresAt  string `json:"expires_at"`
}

// RenewalInput is the byte string a machine signs to renew.
func RenewalInput(machineID, issuedAt, nonce string) []byte {
	return []byte(RenewDomain + "\n" + machineID + "\n" + issuedAt + "\n" + nonce)
}

// Renew exchanges the current credential plus a proof of key possession for
// a new credential.
func (c *Client) Renew(ctx context.Context, key ed25519.PrivateKey, machineID string, now time.Time) (*RenewResponse, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, errs.Wrap(errs.SystemInternal, "A renewal nonce cannot be generated.", err)
	}
	r := RenewRequest{MachineID: machineID, IssuedAt: clock.Format(now), Nonce: base64.RawURLEncoding.EncodeToString(nonce)}
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, RenewalInput(r.MachineID, r.IssuedAt, r.Nonce)))
	var out RenewResponse
	if err := c.do(ctx, "POST", "/sync/v1/credentials/renew", c.Credential, ids.New(), r, &out); err != nil {
		return nil, err
	}
	if out.Credential == "" {
		return nil, errs.New(errs.SyncUnavailable, "The organization service answered the renewal without a credential.")
	}
	if _, err := clock.ParseStrict(out.ExpiresAt); err != nil {
		return nil, errs.New(errs.SyncUnavailable, "The organization service answered the renewal without a valid expiry.")
	}
	return &out, nil
}

// remoteCode extracts the organization service's stable code from an error.
func remoteCode(err error) string {
	var se *ServerError
	if errors.As(err, &se) {
		return se.Code
	}
	return ""
}

// Remote codes after which renewing cannot help: the organization ended this
// machine's standing, and only an approved re-enrollment can restore it.
func terminalRemote(code string) bool {
	switch code {
	case "SYNC_CREDENTIAL_REVOKED", "SYNC_MACHINE_REVOKED", "SYNC_MACHINE_UNKNOWN":
		return true
	}
	return false
}

// renewIfDue renews the credential when it is expiring (or already expired).
func (s *Syncer) renewIfDue(ctx context.Context, st *storage.SyncState) error {
	if st.CredentialExpiresAt == nil {
		return nil
	}
	// The organization ended this machine's standing; renewing cannot help.
	if st.LastRemoteCode != nil && terminalRemote(*st.LastRemoteCode) {
		return nil
	}
	exp, err := clock.ParseStrict(*st.CredentialExpiresAt)
	if err == nil && s.DB.Clock().Now().Add(RenewWindow).Before(exp) {
		return nil
	}
	return s.renew(ctx)
}

// renew performs a renewal and, on success, stores the credential and its
// expiry together. A failed renewal leaves the old credential in place; it is
// audited with the stable code so the reason is never confused with being
// offline (§19.1).
func (s *Syncer) renew(ctx context.Context) error {
	if s.MachineKey == nil {
		return errs.New(errs.SyncAuthFailed, "This installation has no machine key and cannot renew its credential.")
	}
	resp, err := s.Client.Renew(ctx, s.MachineKey, s.MachineID, s.DB.Clock().Now())
	if err != nil {
		s.auditCredential(ctx, EventCredentialRenewFailed, "failed", map[string]any{"code": string(errs.CodeOf(err)), "remote_code": remoteCode(err)})
		return err
	}
	if err := SaveCredential(s.CredDir, resp.Credential); err != nil {
		return err
	}
	s.Client.Credential = resp.Credential
	return s.DB.WithTx(ctx, func(tx *storage.Tx) error {
		cur, err := tx.Q.GetSyncState(ctx)
		if err != nil {
			return err
		}
		cur.CredentialExpiresAt = &resp.ExpiresAt
		if err := tx.PutSyncState(ctx, cur); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, &storage.AuditEvent{ID: ids.New(), MachineID: &s.MachineID, EventType: EventCredentialRenewed, Result: "success",
			Details: map[string]any{"expires_at": resp.ExpiresAt}})
	})
}

func (s *Syncer) auditCredential(ctx context.Context, event, result string, d map[string]any) {
	_ = s.DB.WithTx(ctx, func(tx *storage.Tx) error {
		return tx.AppendAudit(ctx, &storage.AuditEvent{ID: ids.New(), MachineID: &s.MachineID, EventType: event, Result: result, Details: d})
	})
}
