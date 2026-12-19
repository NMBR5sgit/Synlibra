package core

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/policy"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// denialAuditor records authorization denials (AUTHZ §14.1). Denials can be
// raised while the caller already holds the single writer connection (for
// example a delegation check inside a mutation), so they are queued and
// written by one background goroutine rather than synchronously. Allowed
// protected operations are audited inside their own transaction instead, so
// an audit failure there aborts the operation (AUTHZ §14.2, acceptance 14).
type denialAuditor struct {
	db      *storage.DB
	log     *slog.Logger
	ch      chan authorization.Decision
	done    chan struct{}
	once    sync.Once
	mu      sync.RWMutex
	closed  bool
	dropped atomic.Int64
	written atomic.Int64
}

const denialQueue = 1024

func newDenialAuditor(db *storage.DB, log *slog.Logger) *denialAuditor {
	a := &denialAuditor{db: db, log: log, ch: make(chan authorization.Decision, denialQueue), done: make(chan struct{})}
	go a.run()
	return a
}

// record enqueues d without blocking. A full queue drops the record and
// counts it; the count is logged and reported so the loss is never silent.
func (a *denialAuditor) record(d authorization.Decision) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		a.dropped.Add(1)
		return
	}
	select {
	case a.ch <- d:
	default:
		if a.dropped.Add(1)%100 == 1 {
			a.log.Warn("authorization denial audit queue full; denial records dropped", "dropped_total", a.dropped.Load())
		}
	}
}

func (a *denialAuditor) run() {
	defer close(a.done)
	for d := range a.ch {
		batch := []authorization.Decision{d}
	drain:
		for len(batch) < 128 {
			select {
			case x, ok := <-a.ch:
				if !ok {
					break drain
				}
				batch = append(batch, x)
			default:
				break drain
			}
		}
		if a.write(batch) == nil {
			a.written.Add(int64(len(batch)))
			continue
		}
		// Isolate the failing record so one bad record cannot lose the rest.
		for _, d := range batch {
			if err := a.write([]authorization.Decision{d}); err != nil {
				a.dropped.Add(1)
				a.log.Error("authorization denial audit failed", "reason_code", d.Reason, "error", err)
				continue
			}
			a.written.Add(1)
		}
	}
}

func (a *denialAuditor) write(batch []authorization.Decision) error {
	return a.db.WithTx(context.Background(), func(tx *storage.Tx) error {
		for _, d := range batch {
			if err := tx.AppendAudit(context.Background(), authorization.AuditEvent(d, authorization.EventDenied)); err != nil {
				return err
			}
		}
		return nil
	})
}

// close flushes queued records and stops the writer. Safe to call twice.
func (a *denialAuditor) close() {
	a.once.Do(func() {
		a.mu.Lock()
		a.closed = true
		close(a.ch)
		a.mu.Unlock()
		<-a.done
	})
}

// openAuthorization ensures the owner's baseline authority and builds the
// engine (called from Open once identity is verified).
func (i *Instance) openAuthorization(ctx context.Context, o OpenOptions) error {
	err := i.DB.WithTx(ctx, func(tx *storage.Tx) error {
		n, err := authorization.EnsureOwnerAuthority(ctx, tx, i.Identity.OwnerPrincipalID, i.Identity.SystemPrincipalID)
		if n > 0 {
			i.Log.Info("owner baseline authority granted", "grants", n)
		}
		return err
	})
	if err != nil {
		return err
	}
	i.audit = newDenialAuditor(i.DB, i.Log)
	i.Authz = authorization.New(authorization.Options{Clock: o.Clock, SystemPrincipalID: i.Identity.SystemPrincipalID,
		LocalMachineID: i.Identity.MachineID, Restrictions: policy.Source{}, OnDecision: i.audit.record})
	return nil
}

// SystemSubject is the subject for Core-internal operations.
func (i *Instance) SystemSubject() authorization.Subject {
	return authorization.Subject{PrincipalID: i.Identity.SystemPrincipalID, MachineID: i.Identity.MachineID}
}

// OwnerSubject is the subject for the owner acting directly (CLI).
func (i *Instance) OwnerSubject() authorization.Subject {
	return authorization.Subject{PrincipalID: i.Identity.OwnerPrincipalID, MachineID: i.Identity.MachineID}
}

// AuditStats reports denial-audit counters (written, dropped).
func (i *Instance) AuditStats() (written, dropped int64) {
	if i.audit == nil {
		return 0, 0
	}
	return i.audit.written.Load(), i.audit.dropped.Load()
}
