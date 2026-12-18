// Command synlibra-core runs and administers the local Synlibra Core.
//
//	synlibra-core version
//	synlibra-core init    [-config file]
//	synlibra-core check   [-config file]
//	synlibra-core migrate [-config file]
//	synlibra-core serve   [-config file]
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

	"github.com/synlibra/synlibra/internal/config"
	"github.com/synlibra/synlibra/internal/core"
	"github.com/synlibra/synlibra/internal/errs"
	"github.com/synlibra/synlibra/internal/logging"
	"github.com/synlibra/synlibra/internal/storage"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "0.1.0-dev"

const usage = `usage: synlibra-core <command> [-config file] [-data-dir dir]

commands:
  version   print version information
  init      create and bootstrap the data directory
  check     verify database integrity, migrations and audit chain
  migrate   apply pending schema migrations (with verified backup)
  serve     run the Core service until interrupted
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
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if cmd == "version" {
		return printJSON(stdout, map[string]any{"version": Version, "api_version": "1.0", "schema_version": storage.LatestVersion(), "sqlite_min": storage.MinSQLiteVersion})
	}
	cfg, err := config.Load(*cfgPath)
	if *dataDir != "" {
		cfg.DataDir = *dataDir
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
		bad, err := inst.DB.Read().VerifyAuditChain(ctx)
		if err != nil {
			return fail(stderr, err)
		}
		if err := storage.VerifyDatabaseFile(ctx, inst.DB.Path()); err != nil {
			return fail(stderr, err)
		}
		status := "ok"
		if bad != 0 {
			status = "audit_chain_broken"
		}
		code := printJSON(stdout, map[string]any{"status": status, "schema_version": v, "audit_chain_first_bad_sequence": bad})
		if bad != 0 {
			return 1
		}
		return code
	case "serve":
		inst, err := core.Open(ctx, cfg, core.OpenOptions{Log: log})
		if err != nil {
			return fail(stderr, err)
		}
		defer inst.Close()
		sctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		log.Info("core started", "instance_id", inst.Identity.InstanceID, "endpoint", cfg.Endpoint)
		if err := serve(sctx, inst); err != nil {
			return fail(stderr, err)
		}
		log.Info("core stopped")
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n%s", cmd, usage)
		return 2
	}
}

// serve is replaced by the IPC server in Phase 3; until then the process
// holds the data directory open until cancelled.
var serve = func(ctx context.Context, inst *core.Instance) error {
	<-ctx.Done()
	return nil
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
