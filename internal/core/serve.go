package core

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/api"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ipc"
	"github.com/NMBR5sgit/Synlibra/internal/packages"
	"github.com/NMBR5sgit/Synlibra/internal/policy"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/rules"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// DrainTimeout bounds how long shutdown waits for in-flight requests.
const DrainTimeout = 10 * time.Second

// ServeOptions configure Serve.
type ServeOptions struct {
	CoreVersion string
	// Ready, if set, is called once the endpoint is listening.
	Ready func(endpoint string)
	// Limits overrides api.DefaultLimits (tests).
	Limits *api.Limits
	// SyncInterval overrides DefaultSyncInterval; negative disables the loop.
	SyncInterval time.Duration
	// SyncHTTP overrides the synchronization transport (tests).
	SyncHTTP *http.Client
}

// healthHolder is the live health state shared with the API (updated by
// maintenance checks in later phases).
type healthHolder struct {
	p atomic.Pointer[storage.IntegrityReport]
}

// NewServer builds the API server for this instance with every method
// implemented so far registered.
func (i *Instance) NewServer(o ServeOptions) *api.Server {
	h := &healthHolder{}
	h.p.Store(i.Health)
	lim := api.DefaultLimits()
	if o.Limits != nil {
		lim = *o.Limits
	}
	return api.NewServer(api.Deps{DB: i.DB, Blobs: i.Blobs, CoreVersion: o.CoreVersion,
		InstanceID: i.Identity.InstanceID, MachineID: i.Identity.MachineID,
		Health: h.p.Load, Authz: i.Authz, Log: i.Log, Limits: lim,
		ResourceTypes: resources.Types(), MatchingVersions: []string{rules.MatchVersion},
		PackageFormats: []string{packages.FormatName + "/" + packages.FormatVersion}, Signer: i.Signer,
		Requirements: policy.Source{}})
}

// Serve listens on the configured endpoint and serves the API until ctx is
// cancelled. Only the owning OS user is admitted by the transport (the pipe
// DACL / socket mode and the accept-time peer check). If another process
// already holds the endpoint, Core refuses to start (API spec §24).
func (i *Instance) Serve(ctx context.Context, o ServeOptions) error {
	owner, err := i.DB.Read().GetPrincipal(ctx, i.Identity.OwnerPrincipalID)
	if err != nil {
		return err
	}
	if owner == nil || owner.ExternalID == nil {
		return errs.New(errs.SystemRecoveryRequired, "owner principal is missing")
	}
	l, err := ipc.Listen(ipc.ListenConfig{Endpoint: i.Config.Endpoint, AllowedUserIDs: []string{*owner.ExternalID}})
	if err != nil {
		if errors.Is(err, ipc.ErrEndpointInUse) {
			return errs.New(errs.SystemEndpointInUse, "the Core IPC endpoint is already in use by another process")
		}
		return errs.Wrap(errs.SystemInternal, "IPC endpoint cannot be created", err)
	}
	srv := i.NewServer(o)
	if o.SyncInterval >= 0 {
		go i.SyncLoop(ctx, o.CoreVersion, o.SyncInterval, o.SyncHTTP)
	}
	i.Log.Info("api listening", "endpoint", l.Endpoint(), "methods", len(srv.Methods()))
	if o.Ready != nil {
		o.Ready(l.Endpoint())
	}
	err = srv.Serve(ctx, l, DrainTimeout)
	if err != nil && ctx.Err() != nil {
		err = nil // listener closed because we are shutting down
	}
	return err
}
