package packages

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/platform"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// SigningKeyFile is the local publisher signing key, kept in the owner-only
// data directory (never in the database, so database backups and exports
// do not carry the private key).
const SigningKeyFile = "package-signing-key.json"

// Trust-anchor audit events.
const (
	EventAnchorAdded   = "trust_anchor.added"
	EventAnchorRevoked = "trust_anchor.revoked"
)

var keyIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)

type keyFile struct {
	KeyID         string `json:"key_id"`
	PublisherID   string `json:"publisher_id"`
	PublisherName string `json:"publisher_name"`
	Seed          string `json:"seed"`
}

func ed25519Verify(s *Signer, msg, sig []byte) bool {
	return s != nil && ed25519.Verify(s.Key.Public().(ed25519.PublicKey), msg, sig)
}

// PublicKey returns the signer's public key.
func (s *Signer) PublicKey() ed25519.PublicKey { return s.Key.Public().(ed25519.PublicKey) }

// LoadSigner loads the local signing key from dir (nil, nil if none).
func LoadSigner(dir string) (*Signer, error) {
	b, err := os.ReadFile(filepath.Join(dir, SigningKeyFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errs.Wrap(errs.ConfigInvalid, "signing key cannot be read", err)
	}
	var k keyFile
	if err := canonjson.Unmarshal(b, &k); err != nil {
		return nil, errs.Wrap(errs.ConfigInvalid, "signing key file is invalid", err)
	}
	seed, err := base64.StdEncoding.Strict().DecodeString(k.Seed)
	if err != nil || len(seed) != ed25519.SeedSize || !keyIDRe.MatchString(k.KeyID) || k.PublisherID == "" || k.PublisherName == "" {
		return nil, errs.New(errs.ConfigInvalid, "signing key file is invalid")
	}
	return &Signer{KeyID: k.KeyID, PublisherID: k.PublisherID, PublisherName: k.PublisherName, Key: ed25519.NewKeyFromSeed(seed)}, nil
}

// CreateSigner generates a local signing key in dir (which must not already
// hold one) and registers its public key as an active local publisher trust
// anchor, so this installation trusts its own signed exports.
func CreateSigner(ctx context.Context, db *storage.DB, dir, keyID, publisherID, publisherName, actor string) (*Signer, error) {
	if !keyIDRe.MatchString(keyID) {
		return nil, errs.New(errs.APIInvalidRequest, "key ID must match "+keyIDRe.String())
	}
	if n := len([]rune(publisherID)); n < 1 || n > 128 {
		return nil, errs.New(errs.APIInvalidRequest, "publisher ID must be 1 to 128 characters")
	}
	if n := len([]rune(publisherName)); n < 1 || n > 256 {
		return nil, errs.New(errs.APIInvalidRequest, "publisher name must be 1 to 256 characters")
	}
	if err := platform.EnsurePrivateDir(dir); err != nil {
		return nil, errs.Wrap(errs.ConfigInvalid, "key directory cannot be secured", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errs.Wrap(errs.SystemInternal, "", err)
	}
	b, _ := json.MarshalIndent(keyFile{KeyID: keyID, PublisherID: publisherID, PublisherName: publisherName,
		Seed: base64.StdEncoding.EncodeToString(priv.Seed())}, "", "  ")
	p := filepath.Join(dir, SigningKeyFile)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, errs.New(errs.ResourceIdentityConflict, "a signing key already exists")
		}
		return nil, errs.Wrap(errs.DBIOFailure, "signing key cannot be written", err)
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(p)
		return nil, errs.Wrap(errs.DBIOFailure, "signing key cannot be written", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(p)
		return nil, errs.Wrap(errs.DBIOFailure, "signing key cannot be written", err)
	}
	f.Close()
	if _, err := AddLocalAnchor(ctx, db, keyID, pub, &publisherID, nil, actor); err != nil {
		os.Remove(p)
		return nil, err
	}
	return &Signer{KeyID: keyID, PublisherID: publisherID, PublisherName: publisherName, Key: priv}, nil
}

// AddLocalAnchor records an explicit local trust decision (RPS §11.1
// "Standalone trust may be established through an explicit local trust
// decision"). It is reachable only from the owner's CLI, never through the
// agent API, so a key cannot establish its own authority.
func AddLocalAnchor(ctx context.Context, db *storage.DB, keyID string, pub []byte, publisherID, validUntil *string, actor string) (*storage.TrustAnchor, error) {
	if !keyIDRe.MatchString(keyID) {
		return nil, errs.New(errs.APIInvalidRequest, "key ID must match "+keyIDRe.String())
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, errs.New(errs.APIInvalidRequest, "public key must be 32 bytes (Ed25519)")
	}
	if validUntil != nil {
		if _, err := clock.ParseStrict(*validUntil); err != nil {
			return nil, errs.New(errs.APIInvalidRequest, "valid_until must be a UTC RFC 3339 timestamp")
		}
	}
	var a *storage.TrustAnchor
	err := db.WithTx(ctx, func(tx *storage.Tx) error {
		a = &storage.TrustAnchor{ID: ids.NewAt(tx.Now()), Kind: "local_publisher", KeyID: keyID, Algorithm: AlgorithmEd25519,
			PublicKey: pub, PublisherID: publisherID, Status: "active", ValidFrom: tx.NowText(), ValidUntil: validUntil}
		if err := tx.InsertTrustAnchor(ctx, a); err != nil {
			return err
		}
		tt := "trust_anchor"
		det := map[string]any{"key_id": keyID, "anchor_kind": a.Kind, "public_key": base64.StdEncoding.EncodeToString(pub)}
		if publisherID != nil {
			det["publisher_id"] = *publisherID
		}
		return tx.AppendAudit(ctx, &storage.AuditEvent{EventType: EventAnchorAdded, ActorPrincipalID: &actor, TargetType: &tt,
			TargetID: &a.ID, Result: "success", Details: det})
	})
	return a, err
}

// RevokeLocalAnchor revokes every local (non-organizational) anchor with the
// key ID. Revocation is final.
func RevokeLocalAnchor(ctx context.Context, db *storage.DB, keyID, actor string) (int, error) {
	n := 0
	err := db.WithTx(ctx, func(tx *storage.Tx) error {
		as, err := tx.TrustAnchorsByKey(ctx, keyID)
		if err != nil {
			return err
		}
		for _, a := range as {
			if a.OrganizationID != nil || a.Status == "revoked" {
				continue
			}
			if err := tx.SetTrustAnchorStatus(ctx, a.ID, "revoked"); err != nil {
				return err
			}
			tt, id := "trust_anchor", a.ID
			if err := tx.AppendAudit(ctx, &storage.AuditEvent{EventType: EventAnchorRevoked, ActorPrincipalID: &actor, TargetType: &tt,
				TargetID: &id, Result: "success", Details: map[string]any{"key_id": keyID}}); err != nil {
				return err
			}
			n++
		}
		if n == 0 {
			return errs.New(errs.ResourceNotFound, "no active local trust anchor has this key ID")
		}
		return nil
	})
	return n, err
}
