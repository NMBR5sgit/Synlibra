package sync

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/policy"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Backoff bounds (§22): exponential with jitter so a fleet that lost its
// service does not return in lockstep.
const (
	BackoffBase  = 30 * time.Second
	BackoffCap   = time.Hour
	AuditBatchSz = 100
)

// Subscription states (§23).
const (
	SubTrial      = "trial"
	SubActive     = "active"
	SubGrace      = "grace"
	SubSuspended  = "suspended"
	SubTerminated = "terminated"
)

var subStates = map[string]bool{SubTrial: true, SubActive: true, SubGrace: true, SubSuspended: true, SubTerminated: true}

// Syncer runs one synchronization cycle at a time for one machine.
type Syncer struct {
	DB          *storage.DB
	Client      *Client
	Policy      *policy.Manager
	MachineID   string
	CoreVersion string
	// MachineKey proves possession when renewing the credential; CredDir is
	// where the renewed credential is stored.
	MachineKey ed25519.PrivateKey
	CredDir    string
	// Packages, when set, fetches and installs organization packages listed in
	// the active bundle (R-25). Nil means no package fetching.
	Packages PackageFetcher
	// Jitter returns a value in [0,1); nil uses math/rand.
	Jitter func() float64
}

// PackageFetcher installs an organization package by digest.
type PackageFetcher interface {
	FetchPackage(ctx context.Context, sha256 string, size int64) error
	// Reconcile archives organization resources whose package the bundle no
	// longer lists and reinstates those whose package is listed again (R-25
	// §6). listed holds every package digest of the active bundle.
	Reconcile(ctx context.Context, listed []string) error
}

// Result summarizes a cycle.
type Result struct {
	PolicySequence    int64
	PolicyActivated   bool
	PolicyRejected    bool
	AuditUploaded     int
	AuditAckedThrough int64
	SubscriptionState string
	// HealthReported is true when the service accepted this cycle's health
	// report; HealthError carries the stable code when it did not.
	HealthReported bool
	HealthError    string
	// PackageError carries the stable code when a package fetch or install failed
	// (advisory, R-25); empty means all packages were handled.
	PackageError string
	// RecoveryReported is true when the service accepted this cycle's
	// recovery status report; RecoveryError carries the stable code when
	// it did not (R-26).
	RecoveryReported bool
	RecoveryError    string
}

func (s *Syncer) jitter() float64 {
	if s.Jitter != nil {
		return s.Jitter()
	}
	return rand.Float64()
}

// NextBackoff is the wait after n consecutive failures.
func (s *Syncer) NextBackoff(n int64) time.Duration {
	d := BackoffBase
	for i := int64(1); i < n && d < BackoffCap; i++ {
		d *= 2
	}
	d = min(d, BackoffCap)
	// +-20% jitter
	return time.Duration(float64(d) * (0.8 + 0.4*s.jitter()))
}

// Once performs one cycle: policy, audit, heartbeat. It honors a pending
// backoff without contacting the service. A transient failure schedules the
// next attempt; success clears it. A rejected policy bundle is not a
// transport failure: it is reported to the service and the cycle continues.
func (s *Syncer) Once(ctx context.Context) (*Result, error) {
	now := s.DB.Clock().Now()
	st, err := s.DB.Read().GetSyncState(ctx)
	if err != nil {
		return nil, err
	}
	ps, err := s.DB.Read().GetPolicyState(ctx)
	if err != nil {
		return nil, err
	}
	if ps.OrganizationID == nil || st.SyncURL == nil {
		return nil, errs.New(errs.PolicyNotEnrolled, "This installation is not enrolled in an organization.")
	}
	if st.NextAttemptAt != nil {
		if t, err := clock.ParseStrict(*st.NextAttemptAt); err == nil && now.Before(t) {
			return nil, errs.New(errs.SyncBackoff, "Synchronization is waiting before the next attempt.")
		}
	}
	res := &Result{SubscriptionState: st.SubscriptionState}
	if st.SubscriptionState == SubTerminated {
		return res, nil
	}
	err = s.renewIfDue(ctx, st)
	if err == nil {
		err = s.cycle(ctx, st, ps, res)
		// An expired credential is recoverable with proof of key possession;
		// a revoked one is not, and is never retried as if it were.
		if errs.CodeOf(err) == errs.SyncAuthFailed && remoteCode(err) == "SYNC_CREDENTIAL_EXPIRED" {
			if rerr := s.renew(ctx); rerr != nil {
				err = rerr
			} else {
				err = s.cycle(ctx, st, ps, res)
			}
		}
	}
	if ferr := s.finish(ctx, res, err); ferr != nil && err == nil {
		err = ferr
	}
	return res, err
}

func (s *Syncer) cycle(ctx context.Context, st *storage.SyncState, ps *storage.PolicyState, res *Result) error {
	sub := st.SubscriptionState
	setSub := func(v string) {
		if subStates[v] {
			res.SubscriptionState = v
		}
	}
	if sub != SubSuspended {
		l, err := s.Client.Latest(ctx)
		if err != nil {
			return err
		}
		setSub(l.SubscriptionState)
		active := ps.ActiveSequence
		switch {
		case l.Sequence > active:
			env, err := s.Client.Policy(ctx, l.BundleID)
			if err != nil {
				return err
			}
			out, aerr := s.Policy.Apply(ctx, env.Bundle, env.Signature)
			ack := PolicyAck{MachineID: s.MachineID, Sequence: l.Sequence, Status: "activated"}
			if aerr != nil {
				// A refused bundle changes nothing locally; the service is
				// told why, and the cycle goes on with the old policy.
				ack.Status, ack.Reason = "rejected", string(policy.ReasonOf(aerr))
				res.PolicyRejected = true
			} else {
				res.PolicyActivated = !out.Idempotent
				res.PolicySequence = out.Sequence
			}
			if err := s.Client.AcknowledgePolicy(ctx, ack); err != nil {
				return err
			}
		case l.Sequence == active && active > 0:
			if _, err := s.Policy.ConfirmFresh(ctx, active); err != nil {
				return err
			}
			res.PolicySequence = active
		}
	}
	// Package fetching (R-25): advisory, like health and recovery. A failure
	// to fetch or install a package does not stop the cycle.
	if s.Packages != nil {
		if pb, err := s.DB.Read().ActivePolicyBundle(ctx); err == nil && pb != nil {
			if b, _, perr := policy.Parse([]byte(pb.ManifestJSON)); perr == nil {
				listed := make([]string, 0, len(b.ResourcePackages))
				for _, pkg := range b.ResourcePackages {
					listed = append(listed, pkg.SHA256)
					if ferr := s.Packages.FetchPackage(ctx, pkg.SHA256, pkg.Size); ferr != nil {
						res.PackageError = string(errs.CodeOf(ferr))
					}
				}
				// Withdrawal depends only on the bundle's list, never on
				// whether a fetch succeeded: an outage must not archive rules.
				if rerr := s.Packages.Reconcile(ctx, listed); rerr != nil {
					res.PackageError = string(errs.CodeOf(rerr))
				}
			}
		}
	}
	if err := s.uploadAudit(ctx, st, res); err != nil {
		return err
	}
	cur, err := s.DB.Read().GetPolicyState(ctx)
	if err != nil {
		return err
	}
	hb, err := s.Client.Heartbeat(ctx, Heartbeat{MachineID: s.MachineID, CoreVersion: s.CoreVersion, PolicySequence: cur.ActiveSequence, AuditAckedSequence: res.AuditAckedThrough})
	if err != nil {
		return err
	}
	setSub(hb.SubscriptionState)
	// Recovery is advisory too: a service that refuses it must not stop the
	// cycle (R-26).
	if err := s.Client.ReportRecovery(ctx, s.BuildRecoveryReport(ctx)); err != nil {
		res.RecoveryError = string(errs.CodeOf(err))
	} else {
		res.RecoveryReported = true
	}
	// Health is advisory: a service that cannot take it must not stop policy
	// and audit flowing, so a failure is reported, not returned.
	if err := s.Client.ReportHealth(ctx, s.BuildHealth(ctx)); err != nil {
		res.HealthError = string(errs.CodeOf(err))
	} else {
		res.HealthReported = true
	}
	return nil
}

// uploadAudit sends every unacknowledged event in order. The cursor moves
// only to the highest contiguous sequence the service reports as durably
// stored, never past what it accepted, so events are re-sent until safe.
func (s *Syncer) uploadAudit(ctx context.Context, st *storage.SyncState, res *Result) error {
	acked := st.AuditAckedSequence
	res.AuditAckedThrough = acked
	tenant := ""
	if ps, err := s.DB.Read().GetPolicyState(ctx); err == nil && ps.OrganizationID != nil {
		tenant = *ps.OrganizationID
	}
	for {
		evs, err := s.DB.Read().AuditEvents(ctx, storage.AuditFilter{AfterSequence: acked, Limit: AuditBatchSz})
		if err != nil {
			return err
		}
		if len(evs) == 0 {
			return nil
		}
		first, last := evs[0].Sequence, evs[len(evs)-1].Sequence
		batch := AuditBatch{BatchID: batchID(s.MachineID, first, last), FirstSequence: first, LastSequence: last}
		for _, e := range evs {
			batch.Events = append(batch.Events, envelope(tenant, e))
		}
		ack, err := s.Client.UploadAudit(ctx, batch)
		if err != nil {
			return err
		}
		if !ack.DurablyStored || ack.HighestContiguousSeq <= acked {
			return errs.New(errs.SyncRejected, "The organization service did not durably accept the audit batch.")
		}
		through := min(ack.HighestContiguousSeq, last)
		if err := s.DB.WithTx(ctx, func(tx *storage.Tx) error {
			cur, err := tx.Q.GetSyncState(ctx)
			if err != nil {
				return err
			}
			if through > cur.AuditAckedSequence {
				cur.AuditAckedSequence = through
			}
			return tx.PutSyncState(ctx, cur)
		}); err != nil {
			return err
		}
		res.AuditUploaded += int(through - acked)
		acked, res.AuditAckedThrough = through, through
		if through < last {
			// Partially accepted: the remainder stays queued for the next cycle.
			return nil
		}
	}
}

// batchID derives a stable UUID from the machine and range, so a retry after
// a lost answer is the same batch to the service.
func batchID(machine string, first, last int64) string {
	h := sha256.Sum256([]byte(machine + "|" + hexInt(first) + "|" + hexInt(last)))
	b := h[:16]
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

func hexInt(n int64) string {
	return hex.EncodeToString([]byte{byte(n >> 56), byte(n >> 48), byte(n >> 40), byte(n >> 32), byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// envelope maps a local audit event to the upload form (§15.2). Details were
// already screened for secrets and content when the event was recorded.
func envelope(tenant string, e *storage.AuditEvent) map[string]any {
	actor := map[string]any{"type": "system", "id": "synlibra-core"}
	if e.ActorPrincipalID != nil {
		actor = map[string]any{"type": "principal", "id": *e.ActorPrincipalID}
	}
	var target any
	if e.TargetType != nil {
		target = map[string]any{"type": *e.TargetType, "id": e.TargetID}
	}
	d := e.Details
	if d == nil {
		d = map[string]any{}
	}
	return map[string]any{"event_id": e.ID, "tenant_id": tenant, "machine_id": e.MachineID, "sequence": e.Sequence, "event_type": e.EventType,
		"occurred_at": e.OccurredAt, "recorded_at": e.RecordedAt, "policy_sequence": e.PolicySequence, "correlation_id": e.CorrelationID,
		"actor": actor, "target": target, "result": e.Result, "reason_code": e.ReasonCode, "details": d, "event_hash": e.EventHash}
}

// finish records the outcome: success clears failures and backoff; failure
// counts, schedules the next attempt and remembers the stable error code.
func (s *Syncer) finish(ctx context.Context, res *Result, cause error) error {
	return s.DB.WithTx(ctx, func(tx *storage.Tx) error {
		cur, err := tx.Q.GetSyncState(ctx)
		if err != nil {
			return err
		}
		now := tx.Now()
		if res.SubscriptionState != "" {
			cur.SubscriptionState = res.SubscriptionState
		}
		if cause == nil {
			t := clock.Format(now)
			cur.LastSyncAt, cur.LastErrorCode, cur.LastRemoteCode, cur.ConsecutiveFailures, cur.NextAttemptAt = &t, nil, nil, 0, nil
			return tx.PutSyncState(ctx, cur)
		}
		code := string(errs.CodeOf(cause))
		cur.LastErrorCode = &code
		if rc := remoteCode(cause); rc != "" {
			cur.LastRemoteCode = &rc
		}
		// Only transport-class failures back off; a refused credential is
		// not cured by retrying quickly either, so it backs off too.
		cur.ConsecutiveFailures++
		next := clock.Format(now.Add(s.NextBackoff(cur.ConsecutiveFailures)))
		cur.NextAttemptAt = &next
		return tx.PutSyncState(ctx, cur)
	})
}
