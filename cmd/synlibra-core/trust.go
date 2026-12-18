package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"

	"github.com/NMBR5sgit/Synlibra/internal/config"
	"github.com/NMBR5sgit/Synlibra/internal/core"
	"github.com/NMBR5sgit/Synlibra/internal/packages"
)

type trustFlags struct {
	keyID, publicKey, publisherID, publisherName, validUntil string
}

// trustCommand runs the person-only trust and signing-key commands. They
// open the data directory directly (which takes the exclusive lock, so Core
// must be stopped) and act as the owner principal. No API method can do
// this: an agent can never establish trust (RPS §11.1).
func trustCommand(ctx context.Context, cmd string, cfg config.Config, log *slog.Logger, stdout, stderr io.Writer, f trustFlags) int {
	need := func(name, v string) bool {
		if v == "" {
			fmt.Fprintf(stderr, "%s requires -%s\n", cmd, name)
			return false
		}
		return true
	}
	switch cmd {
	case "signing-key-create":
		if !need("key-id", f.keyID) || !need("publisher-id", f.publisherID) || !need("publisher-name", f.publisherName) {
			return 2
		}
	case "trust-add":
		if !need("key-id", f.keyID) || !need("public-key", f.publicKey) {
			return 2
		}
	case "trust-revoke":
		if !need("key-id", f.keyID) {
			return 2
		}
	}
	inst, err := core.Open(ctx, cfg, core.OpenOptions{Log: log})
	if err != nil {
		return fail(stderr, err)
	}
	defer inst.Close()
	owner := inst.Identity.OwnerPrincipalID
	switch cmd {
	case "signing-key-create":
		s, err := packages.CreateSigner(ctx, inst.DB, core.KeysDir(cfg.DataDir), f.keyID, f.publisherID, f.publisherName, owner)
		if err != nil {
			return fail(stderr, err)
		}
		return printJSON(stdout, signerInfo(s))
	case "signing-key-show":
		s, err := packages.LoadSigner(core.KeysDir(cfg.DataDir))
		if err != nil {
			return fail(stderr, err)
		}
		if s == nil {
			fmt.Fprintln(stderr, "no signing key; run signing-key-create")
			return 1
		}
		return printJSON(stdout, signerInfo(s))
	case "trust-add":
		pub, err := base64.StdEncoding.Strict().DecodeString(f.publicKey)
		if err != nil {
			fmt.Fprintln(stderr, "-public-key must be standard base64")
			return 2
		}
		var pid, until *string
		if f.publisherID != "" {
			pid = &f.publisherID
		}
		if f.validUntil != "" {
			until = &f.validUntil
		}
		a, err := packages.AddLocalAnchor(ctx, inst.DB, f.keyID, pub, pid, until, owner)
		if err != nil {
			return fail(stderr, err)
		}
		return printJSON(stdout, map[string]any{"status": "trusted", "anchor_id": a.ID, "key_id": a.KeyID, "publisher_id": a.PublisherID})
	case "trust-revoke":
		n, err := packages.RevokeLocalAnchor(ctx, inst.DB, f.keyID, owner)
		if err != nil {
			return fail(stderr, err)
		}
		return printJSON(stdout, map[string]any{"status": "revoked", "key_id": f.keyID, "anchors_revoked": n})
	default: // trust-list
		as, err := inst.DB.Read().ListTrustAnchors(ctx)
		if err != nil {
			return fail(stderr, err)
		}
		out := make([]map[string]any, 0, len(as))
		for _, a := range as {
			out = append(out, map[string]any{"anchor_id": a.ID, "kind": a.Kind, "key_id": a.KeyID, "algorithm": a.Algorithm,
				"public_key": base64.StdEncoding.EncodeToString(a.PublicKey), "publisher_id": a.PublisherID,
				"organization_id": a.OrganizationID, "status": a.Status, "valid_from": a.ValidFrom, "valid_until": a.ValidUntil})
		}
		return printJSON(stdout, map[string]any{"trust_anchors": out})
	}
}

func signerInfo(s *packages.Signer) map[string]any {
	return map[string]any{"key_id": s.KeyID, "algorithm": packages.AlgorithmEd25519, "publisher_id": s.PublisherID,
		"publisher_name": s.PublisherName, "public_key": base64.StdEncoding.EncodeToString(s.PublicKey())}
}
