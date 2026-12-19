// Command synlibra-core runs and administers the local Synlibra Core.
//
//	synlibra-core version
//	synlibra-core init    [-config file]
//	synlibra-core check   [-config file]
//	synlibra-core migrate [-config file]
//	synlibra-core serve   [-config file]
//	synlibra-core backup  -dir D
//	synlibra-core verify-backup -dir D
//	synlibra-core restore -dir D
//	synlibra-core signing-key-create -key-id K -publisher-id P -publisher-name N
//	synlibra-core signing-key-show
//	synlibra-core trust-add -key-id K -public-key B64 [-publisher-id P] [-valid-until T]
//	synlibra-core trust-revoke -key-id K
//	synlibra-core trust-list
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/NMBR5sgit/Synlibra/internal/config"
	"github.com/NMBR5sgit/Synlibra/internal/core"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/logging"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	orgsync "github.com/NMBR5sgit/Synlibra/internal/sync"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "0.1.0-dev"

const usage = `usage: synlibra-core <command> [-config file] [-data-dir dir] [-endpoint ep]

commands:
  version   print version information
  init      create and bootstrap the data directory
  check     verify database integrity, migrations and audit chain
  migrate   apply pending schema migrations (with verified backup)
  serve     run the Core service until interrupted
  enroll [-invite v]    join an organization (default: $SYNLIBRA_ORG_ENROLLMENT; Core stopped)
sync                  run one synchronization cycle (Core stopped; serving synchronizes automatically)
gc [-dry-run]         reclaim unreferenced blob content (30 min minimum grace; Core stopped)
  agent-set-level -instance I -level N
                        set an agent's capability level (1-3) after verifying its host integration
  backup -dir D         write a verified consistent backup (DB + blobs) to new dir D
  verify-backup -dir D  verify a backup without modifying it
  restore -dir D        verified restore into this data directory (Core must be stopped)
  signing-key-create -key-id K -publisher-id P -publisher-name N
                        create the local package signing key (and trust it)
  signing-key-show      print the signing key's public key for distribution
  trust-add -key-id K -public-key B64 [-publisher-id P] [-valid-until T]
                        trust a publisher's Ed25519 package signing key
  trust-revoke -key-id K  revoke local trust in a key (final)
  trust-list            list trust anchors

Trust and signing commands are for the person only and need Core stopped.
`

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "configuration file (JSON)")
	dataDir := fs.String("data-dir", "", "override data_dir")
	target := fs.String("dir", "", "backup directory (backup: must not exist)")
	endpoint := fs.String("endpoint", "", "override the IPC endpoint")
	keyID := fs.String("key-id", "", "signing key identifier")
	pubKey := fs.String("public-key", "", "base64 Ed25519 public key (trust-add)")
	publisherID := fs.String("publisher-id", "", "package publisher identifier")
	publisherName := fs.String("publisher-name", "", "package publisher display name")
	instance := fs.String("instance", "", "agent instance identifier (agent-set-level)")
	level := fs.Int("level", 0, "capability level 1-3 (agent-set-level)")
	invite := fs.String("invite", "", "enroll: invitation (default: "+orgsync.EnvEnrollment+")")
	dryRun := fs.Bool("dry-run", false, "gc: report without changing anything")
	validUntil := fs.String("valid-until", "", "UTC RFC 3339 end of trust (trust-add)")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if cmd == "version" {
		return printJSON(stdout, map[string]any{"version": Version, "api_version": "1.0", "schema_version": storage.LatestVersion(), "sqlite_min": storage.MinSQLiteVersion})
	}
	cfg, err := config.Load(*cfgPath)
	if *dataDir != "" || *endpoint != "" {
		if *dataDir != "" {
			cfg.DataDir = *dataDir
		}
		if *endpoint != "" {
			cfg.Endpoint = *endpoint
		}
		err = cfg.Validate()
	}
	if err != nil {
		return fail(stderr, err)
	}
	log, closer, err := logging.Open(cfg.LogFile, cfg.LogLevel)
	if err != nil {
		return fail(stderr, errs.Wrap(errs.ConfigInvalid, "log file cannot be opened", err))
	}
	defer closer.Close()

	switch cmd {
	case "init":
		inst, err := core.Open(ctx, cfg, core.OpenOptions{Init: true, Log: log})
		if err != nil {
			return fail(stderr, err)
		}
		defer inst.Close()
		return printJSON(stdout, map[string]any{"status": "initialized", "instance_id": inst.Identity.InstanceID, "data_dir": cfg.DataDir})
	case "check", "migrate":
		// Opening applies pending migrations (with a verified pre-migration
		// backup) and runs integrity, FK and audit-chain checks.
		inst, err := core.Open(ctx, cfg, core.OpenOptions{Log: log})
		if err != nil {
			return fail(stderr, err)
		}
		defer inst.Close()
		v, _ := inst.DB.SchemaVersion(ctx)
		// Maintenance-grade check: re-hash every blob (startup only checks presence/size).
		rep, err := inst.DB.CheckIntegrity(ctx, inst.Blobs, storage.CheckOptions{VerifyBlobHashes: true, Repair: true, RequiredSettings: core.RequiredSettings})
		if err != nil {
			return fail(stderr, err)
		}
		printJSON(stdout, map[string]any{"status": rep.State, "schema_version": v, "integrity": rep})
		if rep.State != storage.HealthOK {
			return 1
		}
		return 0
	case "agent-set-level":
		if !ids.IsUUID(*instance) || *level < 1 || *level > 3 {
			fmt.Fprintln(stderr, "agent-set-level requires -instance (UUID) and -level 1-3")
			return 2
		}
		inst, err := core.Open(ctx, cfg, core.OpenOptions{Log: log})
		if err != nil {
			return fail(stderr, err)
		}
		defer inst.Close()
		err = inst.DB.WithTx(ctx, func(tx *storage.Tx) error {
			a, err := tx.Q.GetAgentInstance(ctx, *instance)
			if err != nil {
				return err
			}
			if a == nil {
				return errs.New(errs.APIAgentNotRegistered, "")
			}
			if err := tx.UpdateAgentInstance(ctx, a.ID, a.Status, *level, a.Capabilities); err != nil {
				return err
			}
			tt, res := "agent_instance", "success"
			return tx.AppendAudit(ctx, &storage.AuditEvent{ID: ids.New(), ActorPrincipalID: &a.UserPrincipalID, EventType: "agent.level_changed",
				TargetType: &tt, TargetID: &a.ID, Result: res, Details: map[string]any{"from": a.CapabilityLevel, "to": *level}})
		})
		if err != nil {
			return fail(stderr, err)
		}
		return printJSON(stdout, map[string]any{"status": "updated", "agent_instance_id": *instance, "capability_level": *level})
	case "enroll":
		v := *invite
		if v == "" {
			v = os.Getenv(orgsync.EnvEnrollment)
		}
		if v == "" {
			fmt.Fprintf(stderr, "enroll requires -invite or %s\n", orgsync.EnvEnrollment)
			return 2
		}
		inst, err := core.Open(ctx, cfg, core.OpenOptions{Log: log})
		if err != nil {
			return fail(stderr, err)
		}
		defer inst.Close()
		if err := inst.Enroll(ctx, v, Version, nil); err != nil {
			return fail(stderr, err)
		}
		return printJSON(stdout, map[string]any{"status": "enrolled"})
	case "sync":
		inst, err := core.Open(ctx, cfg, core.OpenOptions{Log: log})
		if err != nil {
			return fail(stderr, err)
		}
		defer inst.Close()
		s, err := inst.Syncer(ctx, Version, nil)
		if err != nil {
			return fail(stderr, err)
		}
		if s == nil {
			return printJSON(stdout, map[string]any{"status": "standalone"})
		}
		res, err := s.Once(ctx)
		if err != nil {
			return fail(stderr, err)
		}
		return printJSON(stdout, map[string]any{"status": "ok", "sync": res})
	case "gc":
		inst, err := core.Open(ctx, cfg, core.OpenOptions{Log: log})
		if err != nil {
			return fail(stderr, err)
		}
		defer inst.Close()
		rep, err := inst.DB.CollectBlobs(ctx, inst.Blobs, storage.MinGCGrace, *dryRun)
		if err != nil {
			return fail(stderr, err)
		}
		return printJSON(stdout, map[string]any{"status": "ok", "gc": rep})
	case "backup", "verify-backup":
		if *target == "" {
			fmt.Fprintf(stderr, "%s requires -dir\n", cmd)
			return 2
		}
		if cmd == "verify-backup" {
			m, err := core.VerifyBackup(ctx, *target)
			if err != nil {
				return fail(stderr, err)
			}
			return printJSON(stdout, map[string]any{"status": "valid", "manifest": m})
		}
		inst, err := core.Open(ctx, cfg, core.OpenOptions{Log: log})
		if err != nil {
			return fail(stderr, err)
		}
		defer inst.Close()
		m, err := inst.Backup(ctx, *target)
		if err != nil {
			return fail(stderr, err)
		}
		return printJSON(stdout, map[string]any{"status": "created", "manifest": m})
	case "restore":
		if *target == "" {
			fmt.Fprintf(stderr, "%s requires -dir (the backup directory)\n", cmd)
			return 2
		}
		// Core must be stopped: the data directory lock proves it.
		res, err := core.Restore(ctx, core.RestoreOptions{Dir: *target, Confirm: cfg.DataDir,
			Audit: nil})
		if err != nil {
			return fail(stderr, err)
		}
		return printJSON(stdout, map[string]any{"status": "restored", "restore": res})
	case "serve":
		inst, err := core.Open(ctx, cfg, core.OpenOptions{Log: log})
		if err != nil {
			return fail(stderr, err)
		}
		defer inst.Close()
		sctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		log.Info("core started", "instance_id", inst.Identity.InstanceID, "endpoint", cfg.Endpoint)
		if err := inst.Serve(sctx, core.ServeOptions{CoreVersion: Version}); err != nil {
			return fail(stderr, err)
		}
		log.Info("core stopped")
		return 0
	case "signing-key-create", "signing-key-show", "trust-add", "trust-revoke", "trust-list":
		return trustCommand(ctx, cmd, cfg, log, stdout, stderr, trustFlags{keyID: *keyID, publicKey: *pubKey,
			publisherID: *publisherID, publisherName: *publisherName, validUntil: *validUntil})
	default:
		fmt.Fprintf(stderr, "unknown command %q\n%s", cmd, usage)
		return 2
	}
}

func printJSON(w io.Writer, v any) int {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Fprintln(w, string(b))
	return 0
}

func fail(w io.Writer, err error) int {
	code := errs.CodeOf(err)
	msg := err.Error()
	if e := errs.As(err); e != nil {
		msg = e.Message // never expose internal causes (paths, SQL)
	}
	b, _ := json.Marshal(map[string]any{"error": map[string]any{"code": code, "message": msg}})
	fmt.Fprintln(w, string(b))
	return 1
}
