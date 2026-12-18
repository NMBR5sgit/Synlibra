// Package core wires the Core process together: data directory, exclusive
// lock, database, blob store and the bootstrap identity records.
package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/config"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/packages"
	"github.com/NMBR5sgit/Synlibra/internal/platform"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
)

// Identity holds the bootstrap identifiers of an initialized Core.
type Identity struct {
	InstanceID        string
	SystemPrincipalID string
	OwnerPrincipalID  string
	MachineID         string
}

// Instance is an opened Core data directory.
type Instance struct {
	Config   config.Config
	DB       *storage.DB
	Blobs    *blobs.Store
	Identity Identity
	// Health is the startup integrity report (healthy/degraded/recovery_required).
	Health *storage.IntegrityReport
	Log    *slog.Logger
	// Authz is the single authorization engine shared by every entry point.
	Authz *authorization.Engine
	// Signer is the local package signing key (nil if none was created).
	Signer *packages.Signer
	audit  *denialAuditor
	lock   *platform.Lock
}

// RequiredSettings are the bootstrap singletons that must exist (DB spec §13).
var RequiredSettings = []string{
	storage.SettingCoreInstanceID, storage.SettingSystemPrincipal, storage.SettingOwnerPrincipalID,
	storage.SettingMachineID, storage.SettingInitializedAt, storage.SettingAuthzGeneration,
}

// DBPath returns the database file path for a data directory.
func DBPath(dataDir string) string { return filepath.Join(dataDir, "core.db") }

// KeysDir returns the owner-only directory holding the local package
// signing key.
func KeysDir(dataDir string) string { return filepath.Join(dataDir, "keys") }

// OpenOptions control Open.
type OpenOptions struct {
	// Init creates and bootstraps a new data directory if none exists.
	Init  bool
	Clock clock.Clock
	Log   *slog.Logger
}

// Open locks the data directory, opens (or initializes) the database, runs
// startup checks and loads the bootstrap identity.
func Open(ctx context.Context, cfg config.Config, o OpenOptions) (*Instance, error) {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Clock == nil {
		o.Clock = clock.System{}
	}
	if err := platform.EnsurePrivateDir(cfg.DataDir); err != nil {
		return nil, errs.Wrap(errs.DBIOFailure, "data directory cannot be prepared", err)
	}
	lock, err := platform.AcquireLock(cfg.DataDir)
	if err != nil {
		if errors.Is(err, platform.ErrLocked) {
			return nil, errs.New(errs.DBLocked, "another Core process is using this data directory")
		}
		return nil, errs.Wrap(errs.DBIOFailure, "data directory lock cannot be taken", err)
	}
	inst := &Instance{Config: cfg, Log: o.Log, lock: lock}
	ok := false
	defer func() {
		if !ok {
			inst.Close()
		}
	}()
	inst.DB, err = storage.Open(ctx, DBPath(cfg.DataDir), storage.Options{Create: o.Init, BusyTimeout: cfg.BusyTimeout(), Clock: o.Clock})
	if err != nil {
		return nil, err
	}
	if inst.Blobs, err = blobs.Open(filepath.Join(cfg.DataDir, "blobs")); err != nil {
		return nil, err
	}
	id, found, err := loadIdentity(ctx, inst.DB)
	if err != nil {
		return nil, err
	}
	if !found {
		if !o.Init {
			return nil, errs.New(errs.DBNotInitialized, "database is not initialized; run 'synlibra-core init'")
		}
		if id, err = bootstrap(ctx, inst.DB); err != nil {
			return nil, err
		}
		o.Log.Info("core initialized", "instance_id", id.InstanceID)
	}
	if err := verifyIdentity(ctx, inst.DB, id); err != nil {
		return nil, err
	}
	inst.Identity = id
	if err := inst.openAuthorization(ctx, o); err != nil {
		return nil, err
	}
	// DB spec §10/§13. We hold the exclusive lock, so every temp file is
	// abandoned. Missing/corrupt blobs are recorded explicitly (Repair).
	rep, err := inst.DB.CheckIntegrity(ctx, inst.Blobs, storage.CheckOptions{
		TempAge: time.Nanosecond, Repair: true, RequiredSettings: RequiredSettings})
	if err != nil {
		return nil, err
	}
	inst.Health = rep
	if inst.Signer, err = packages.LoadSigner(KeysDir(cfg.DataDir)); err != nil {
		// Signing is optional; a broken key file disables it visibly.
		o.Log.Error("package signing key unusable; signing disabled", "error", err)
		inst.Signer = nil
	}
	if rep.State != storage.HealthOK {
		// Named degraded/recovery state; never continue silently (§13).
		o.Log.Warn("core integrity problems", "state", rep.State, "problems", len(rep.Problems), "audit_first_bad_sequence", rep.AuditFirstBadSeq)
	}
	ok = true
	return inst, nil
}

// Close releases the database and the lock.
func (i *Instance) Close() error {
	var e error
	if i.audit != nil {
		i.audit.close() // flush denial records before the database closes
		i.audit = nil
	}
	if i.DB != nil {
		e = i.DB.Close()
		i.DB = nil
	}
	if i.lock != nil {
		e = errors.Join(e, i.lock.Release())
		i.lock = nil
	}
	return e
}

func loadIdentity(ctx context.Context, db *storage.DB) (Identity, bool, error) {
	q := db.Read()
	var id Identity
	found, err := q.GetSetting(ctx, storage.SettingCoreInstanceID, &id.InstanceID)
	if err != nil || !found {
		return id, false, err
	}
	for k, dst := range map[string]*string{
		storage.SettingSystemPrincipal:  &id.SystemPrincipalID,
		storage.SettingOwnerPrincipalID: &id.OwnerPrincipalID,
		storage.SettingMachineID:        &id.MachineID,
	} {
		ok, err := q.GetSetting(ctx, k, dst)
		if err != nil {
			return id, false, err
		}
		if !ok {
			return id, false, errs.Newf(errs.SystemRecoveryRequired, "bootstrap setting %s is missing", k)
		}
	}
	return id, true, nil
}

// verifyIdentity checks that the owning OS user is the recorded owner, so a
// copied data directory is not silently used by a different account.
func verifyIdentity(ctx context.Context, db *storage.DB, id Identity) error {
	q := db.Read()
	owner, err := q.GetPrincipal(ctx, id.OwnerPrincipalID)
	if err != nil {
		return err
	}
	sys, err := q.GetPrincipal(ctx, id.SystemPrincipalID)
	if err != nil {
		return err
	}
	m, err := q.GetMachine(ctx, id.MachineID)
	if err != nil {
		return err
	}
	if owner == nil || sys == nil || m == nil || sys.Type != "system" || owner.Type != "local_user" {
		return errs.New(errs.SystemRecoveryRequired, "bootstrap identity records are inconsistent")
	}
	uid, err := platform.CurrentUserID()
	if err != nil {
		return errs.Wrap(errs.SystemInternal, "current user cannot be determined", err)
	}
	if owner.ExternalID == nil || *owner.ExternalID != uid || owner.IDNamespace == nil || *owner.IDNamespace != platform.UserIDNamespace {
		return errs.New(errs.SystemRecoveryRequired, "data directory belongs to a different operating-system user")
	}
	return nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func bootstrap(ctx context.Context, db *storage.DB) (Identity, error) {
	uid, err := platform.CurrentUserID()
	if err != nil {
		return Identity{}, errs.Wrap(errs.SystemInternal, "current user cannot be determined", err)
	}
	host, _ := os.Hostname()
	userName := os.Getenv("USERNAME")
	if userName == "" {
		userName = os.Getenv("USER")
	}
	if userName == "" {
		userName = "Local user"
	}
	id := Identity{InstanceID: ids.New(), SystemPrincipalID: ids.New(), OwnerPrincipalID: ids.New(), MachineID: ids.New()}
	ns := platform.UserIDNamespace
	err = db.WithTx(ctx, func(tx *storage.Tx) error {
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: id.SystemPrincipalID, Type: "system", DisplayName: "Synlibra Core", Source: "system", Status: "active"}); err != nil {
			return err
		}
		if err := tx.InsertPrincipal(ctx, &storage.Principal{ID: id.OwnerPrincipalID, Type: "local_user", IDNamespace: &ns, ExternalID: &uid,
			DisplayName: userName, Source: "local", Status: "active"}); err != nil {
			return err
		}
		if err := tx.InsertMachine(ctx, &storage.Machine{ID: id.MachineID, Fingerprint: randomHex(32), Status: "active"}); err != nil {
			return err
		}
		for k, v := range map[string]any{
			storage.SettingCoreInstanceID:   id.InstanceID,
			storage.SettingSystemPrincipal:  id.SystemPrincipalID,
			storage.SettingOwnerPrincipalID: id.OwnerPrincipalID,
			storage.SettingMachineID:        id.MachineID,
			storage.SettingInitializedAt:    tx.NowText(),
			storage.SettingAuthzGeneration:  int64(1),
		} {
			if err := tx.SetSetting(ctx, k, v, &id.SystemPrincipalID); err != nil {
				return err
			}
		}
		if err := tx.PutPolicyState(ctx, &storage.PolicyState{}); err != nil {
			return err
		}
		target := "core"
		return tx.AppendAudit(ctx, &storage.AuditEvent{ActorPrincipalID: &id.SystemPrincipalID, MachineID: &id.MachineID,
			EventType: "core.initialized", TargetType: &target, TargetID: &id.InstanceID, Result: "success",
			Details: map[string]any{"hostname_present": host != "", "schema_version": storage.LatestVersion()}})
	})
	return id, err
}
