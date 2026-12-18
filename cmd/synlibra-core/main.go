// Command synlibra-core runs and administers the local Synlibra Core.
//
//	synlibra-core version
//	synlibra-core init    [-config file]
//	synlibra-core check   [-config file]
//	synlibra-core migrate [-config file]
//	synlibra-core serve   [-config file]
//	synlibra-core backup  -dir D
//	synlibra-core verify-backup -dir D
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
	"github.com/NMBR5sgit/Synlibra/internal/logging"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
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
  backup -dir D         write a verified consistent backup (DB + blobs) to new dir D
  verify-backup -dir D  verify a backup without modifying it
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
