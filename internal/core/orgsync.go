package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/features"
	"github.com/NMBR5sgit/Synlibra/internal/packages"
	"github.com/NMBR5sgit/Synlibra/internal/policy"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	orgsync "github.com/NMBR5sgit/Synlibra/internal/sync"
	"github.com/NMBR5sgit/Synlibra/internal/transfers"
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
	// The organization sync installs packages through the same services the
	// API exposes, so an org package is held to exactly the import rules a
	// user import is (R-25).
	res := resources.NewService(i.Authz, features.List)
	xfer := transfers.New(i.DB, i.Blobs, i.Authz)
	pkg := packages.New(i.DB, i.Blobs, res, xfer)
	return &orgsync.Syncer{DB: i.DB, Client: c, MachineID: i.Identity.MachineID, CoreVersion: coreVersion, MachineKey: key, CredDir: i.Config.DataDir,
		Packages: &packageFetcher{client: c, db: i.DB, xfer: xfer, pkg: pkg, res: res, sysID: i.Identity.SystemPrincipalID, machineID: i.Identity.MachineID},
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

// packageFetcher implements orgsync.PackageFetcher (R-25): it downloads an
// organization package from the vault, verifies its declared size and digest,
// and installs it as organization content through the existing package import
// pipeline. The install runs as the system principal — organization content is
// Core-internal state, not a user operation — and requires a trusted
// signature, so a package signed by an unknown or revoked key is never
// installed. A package this Core has already committed is skipped, keeping
// repeated cycles from reinstalling the same content.
type packageFetcher struct {
	client    *orgsync.Client
	db        *storage.DB
	xfer      *transfers.Service
	pkg       *packages.Service
	res       *resources.Service
	sysID     string
	machineID string
}

var shaHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (f *packageFetcher) FetchPackage(ctx context.Context, sha string, size int64) error {
	if !shaHex.MatchString(sha) || size <= 0 {
		return errs.New(errs.PackageInvalid, "The bundle lists a package with an invalid digest or size.")
	}
	// Dedupe: a package this Core already committed is not installed again.
	done, err := f.db.Read().CommittedImportByPackageHash(ctx, sha)
	if err != nil {
		return err
	}
	if done != nil {
		return nil
	}
	body, err := f.client.FetchPackage(ctx, sha)
	if err != nil {
		return err
	}
	if int64(len(body)) != size {
		return errs.New(errs.PackageInvalid, "The fetched package does not match its declared size.")
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != sha {
		return errs.New(errs.PackageInvalid, "The fetched package does not match its declared digest.")
	}
	// Stage the bytes as an upload transfer of the system principal: the
	// import pipeline consumes a finished transfer, and Finish verifies the
	// digest again before the content becomes a blob.
	subj := authorization.Subject{PrincipalID: f.sysID, MachineID: f.machineID}
	owner := transfers.Owner{Subject: subj}
	caller := resources.Caller{Subject: subj}
	x, err := f.xfer.Begin(ctx, owner, transfers.BeginInput{Direction: "upload", ContentSize: size, SHA256: sha,
		MediaType: transfers.PackageMediaType, Purpose: transfers.PurposePackage})
	if err != nil {
		return err
	}
	if err := f.stage(ctx, owner, x.TransferID, body); err != nil {
		return err
	}
	rep, err := f.pkg.Validate(ctx, caller, packages.ValidateInput{TransferID: x.TransferID, Operation: packages.OpInstallUpdate,
		Scope: "organization", Activate: true, RequireTrusted: true})
	if err != nil {
		return err
	}
	prep, err := f.pkg.Prepare(ctx, caller, packages.ImportInput{ValidatedImportID: rep.ValidatedImportID, Operation: packages.OpInstallUpdate,
		ExpectedChanges: rep.ExpectedChanges})
	if err != nil {
		return err
	}
	return f.db.WithTx(ctx, func(tx *storage.Tx) error {
		_, err := f.pkg.Commit(ctx, tx, caller, prep)
		return err
	})
}

// withdrawable are the states an organization resource can be archived from
// when its package leaves the bundle. Quarantined and deleted resources are
// left to their own sensitive permissions.
var withdrawable = map[string]bool{"draft": true, "pending_validation": true, "active": true, "inactive": true, "deprecated": true}

// Reconcile applies R-25 §6, the way the Standing Rules Database treats a rule
// the dashboard withdraws: its history is kept and it stops being delivered.
// An organization resource whose every installing package has left the bundle
// is archived; one archived earlier whose package is listed again is
// reinstated. A resource that any still-listed package covers is untouched, and
// personal resources are never considered (they have no organization). Each
// change is one audited lifecycle transition by the system principal.
func (f *packageFetcher) Reconcile(ctx context.Context, listed []string) error {
	keep := make(map[string]bool, len(listed))
	for _, h := range listed {
		keep[h] = true
	}
	items, err := f.db.Read().OrgPackageResources(ctx, f.sysID)
	if err != nil {
		return err
	}
	caller := resources.Caller{Subject: authorization.Subject{PrincipalID: f.sysID, MachineID: f.machineID}}
	var first error
	for _, it := range items {
		covered := false
		for _, h := range it.Hashes {
			covered = covered || keep[h]
		}
		var steps []string
		var reason string
		switch {
		case !covered && withdrawable[it.State]:
			steps, reason = []string{"archived"}, "The organization no longer lists the package that installed this resource."
		case covered && it.State == "archived":
			steps, reason = []string{"inactive", "active"}, "The organization lists the package that installed this resource again."
		default:
			continue
		}
		err := f.db.WithTx(ctx, func(tx *storage.Tx) error {
			for _, st := range steps {
				r, err := tx.GetResource(ctx, it.ResourceID)
				if err != nil || r == nil || r.CurrentRevisionID == nil {
					return err
				}
				if _, err := f.res.SetState(ctx, tx, caller, resources.SetStateInput{ResourceID: r.ID,
					ExpectedRevisionID: *r.CurrentRevisionID, NewState: st, Reason: reason}); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

// stage uploads the package bytes to the transfer in order and finishes it.
// A failed staging is cancelled, so no partial transfer lingers.
func (f *packageFetcher) stage(ctx context.Context, owner transfers.Owner, id string, body []byte) error {
	for off := int64(0); off < int64(len(body)); off += transfers.MaxChunkSize {
		end := min(off+transfers.MaxChunkSize, int64(len(body)))
		index := off / transfers.MaxChunkSize
		if _, err := f.xfer.Upload(ctx, owner, id, index, off, body[off:end]); err != nil {
			_, _ = f.xfer.Cancel(ctx, owner, id) // best effort
			return err
		}
	}
	if _, err := f.xfer.Finish(ctx, owner, id); err != nil {
		return err
	}
	return nil
}
