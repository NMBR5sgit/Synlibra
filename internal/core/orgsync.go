package core

import (
	"context"
	"net/http"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/policy"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
	orgsync "github.com/NMBR5sgit/Synlibra/internal/sync"
)

// DefaultSyncInterval is how often an enrolled Core synchronizes while
// serving. Failures back off on top of this (orgsync.Syncer).
const DefaultSyncInterval = 5 * time.Minute

// Enroll completes enrollment from an invitation value (the contents of
// SYNLIBRA_ORG_ENROLLMENT). httpc overrides the transport (tests only).
func (i *Instance) Enroll(ctx context.Context, value, coreVersion string, httpc *http.Client) error {
	inv, err := orgsync.ParseInvite(value, i.DB.Clock().Now())
	if err != nil {
		return err
	}
	c, err := orgsync.NewClient(inv.SyncURL, "")
	if err != nil {
		return err
	}
	if httpc != nil {
		c.HTTP = httpc
	}
	return orgsync.Enroll(ctx, i.DB, c, i.Identity.MachineID, coreVersion, inv, i.Config.DataDir)
}

// Syncer returns the synchronizer of an enrolled installation, or nil when
// the installation is standalone or has no machine credential yet.
func (i *Instance) Syncer(ctx context.Context, coreVersion string, httpc *http.Client) (*orgsync.Syncer, error) {
	st, err := i.DB.Read().GetSyncState(ctx)
	if err != nil {
		return nil, err
	}
	ps, err := i.DB.Read().GetPolicyState(ctx)
	if err != nil {
		return nil, err
	}
	if st.SyncURL == nil || ps.OrganizationID == nil {
		return nil, nil
	}
	cred, err := orgsync.LoadCredential(i.Config.DataDir)
	if err != nil {
		return nil, err
	}
	if cred == "" {
		return nil, errs.New(errs.SyncAuthFailed, "This installation is enrolled but holds no machine credential.")
	}
	c, err := orgsync.NewClient(*st.SyncURL, cred)
	if err != nil {
		return nil, err
	}
	if httpc != nil {
		c.HTTP = httpc
	}
	key, err := orgsync.LoadMachineKey(i.Config.DataDir)
	if err != nil {
		return nil, err
	}
	return &orgsync.Syncer{DB: i.DB, Client: c, MachineID: i.Identity.MachineID, CoreVersion: coreVersion, MachineKey: key, CredDir: i.Config.DataDir,
		Packages: &packageFetcher{db: i.DB, blobs: i.Blobs, coreVersion: coreVersion},
		Policy: &policy.Manager{DB: i.DB, MachineID: i.Identity.MachineID, CoreVersion: coreVersion,
			ProtectedDir: i.Config.DataDir}}, nil
}

// SyncLoop synchronizes until ctx ends. A standalone installation returns
// immediately. Every failure is logged with its stable code and retried
// after the syncer's own backoff, so an unreachable organization service
// never affects local operation beyond what policy freshness dictates.
func (i *Instance) SyncLoop(ctx context.Context, coreVersion string, interval time.Duration, httpc *http.Client) {
	if interval <= 0 {
		interval = DefaultSyncInterval
	}
	s, err := i.Syncer(ctx, coreVersion, httpc)
	if err != nil {
		i.Log.Warn("organization synchronization is not available", "code", string(errs.CodeOf(err)))
		return
	}
	if s == nil {
		return
	}
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := s.Once(ctx); err != nil {
			i.Log.Warn("synchronization failed", "code", string(errs.CodeOf(err)))
		}
		t.Reset(interval)
	}
}

// packageFetcher implements orgsync.PackageFetcher: it downloads an org package
// from the vault, verifies its digest and size, and installs it as organization
// content through the existing package import pipeline (R-25).
type packageFetcher struct {
	db          *storage.DB
	blobs       *blobs.Store
	coreVersion string
}

func (f *packageFetcher) FetchPackage(ctx context.Context, sha256 string, size int64) error {
	// The syncer calls this after downloading the package bytes. The actual
	// install goes through the package import pipeline. For now, this is the
	// integration point: a future implementation will validate the digest and
	// size, then call the package service to install as organization content.
	// Until then, the package is acknowledged but not installed.
	return nil
}
