package sync

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

const maxResponseBytes = 16 << 20

// EnrollRequest and EnrollResponse are the /sync/v1/enroll bodies.
type EnrollRequest struct {
	InvitationID string `json:"invitation_id"`
	Token        string `json:"token"`
	MachineID    string `json:"machine_id"`
	CoreVersion  string `json:"core_version"`
	// MachinePublicKey is the Ed25519 key (base64) whose private half never
	// leaves this machine; later renewals prove possession of it.
	MachinePublicKey string `json:"machine_public_key"`
}

type EnrollResponse struct {
	TenantID            string `json:"tenant_id"`
	Credential          string `json:"credential"`
	CredentialExpiresAt string `json:"credential_expires_at"`
	SubscriptionState   string `json:"subscription_state"`
}

// LatestPolicy is the /sync/v1/policy/latest answer.
type LatestPolicy struct {
	Sequence          int64  `json:"sequence"`
	BundleID          string `json:"policy_bundle_id"`
	SubscriptionState string `json:"subscription_state"`
}

// PolicyEnvelope is the /sync/v1/policy/{id} answer. The bundle is kept as
// raw JSON: Core re-canonicalizes and verifies it itself.
type PolicyEnvelope struct {
	Bundle    json.RawMessage `json:"bundle"`
	Signature string          `json:"signature"`
}

// ServerError is a stable error answered by the organization service.
type ServerError struct {
	Status int
	Code   string
}

func (e *ServerError) Error() string { return "organization service answered " + e.Code }

// Client is the outbound HTTPS client. TLS 1.3 is the minimum; tests inject
// the transport trust roots through HTTP.
type Client struct {
	BaseURL    string
	Credential string
	HTTP       *http.Client
}

// NewClient builds a client with TLS 1.3 and bounded timeouts.
func NewClient(base, credential string) (*Client, error) {
	if _, err := ValidateSyncURL(base); err != nil {
		return nil, err
	}
	return &Client{BaseURL: base, Credential: credential, HTTP: &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}, ResponseHeaderTimeout: 20 * time.Second},
		// Redirects could carry the credential to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *Client) do(ctx context.Context, method, path, bearer, idem string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return errs.Wrap(errs.SyncRejected, "The request cannot be encoded.", err)
		}
		rdr = bytes.NewReader(b)
	}
	u, err := url.JoinPath(c.BaseURL, path)
	if err != nil {
		return errs.Wrap(errs.SyncRejected, "The request address is invalid.", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return errs.Wrap(errs.SyncRejected, "The request cannot be built.", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return errs.Wrap(errs.SyncUnavailable, "The organization service cannot be reached.", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(data) > maxResponseBytes {
		return errs.New(errs.SyncUnavailable, "The organization service answer is unreadable or too large.")
	}
	if resp.StatusCode/100 != 2 {
		return serverError(resp, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return errs.Wrap(errs.SyncUnavailable, "The organization service answer is malformed.", err)
		}
	}
	return nil
}

// serverError maps a non-2xx answer to a stable error.
func serverError(resp *http.Response, data []byte) error {
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(data, &e)
	se := &ServerError{Status: resp.StatusCode, Code: e.Code}
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return errs.Wrap(errs.SyncAuthFailed, "The organization service rejected this machine's credential.", se).WithDetails(map[string]any{"remote_code": e.Code})
	case resp.StatusCode == 429 || resp.StatusCode >= 500:
		return errs.Wrap(errs.SyncUnavailable, "The organization service is temporarily unavailable.", se)
	}
	return errs.Wrap(errs.SyncRejected, "The organization service rejected the request.", se).WithDetails(map[string]any{"remote_code": e.Code})
}

// Enroll presents an invitation; the invitation token is the credential.
func (c *Client) Enroll(ctx context.Context, r EnrollRequest) (*EnrollResponse, error) {
	var out EnrollResponse
	if err := c.do(ctx, "POST", "/sync/v1/enroll", r.Token, r.InvitationID, r, &out); err != nil {
		if errs.CodeOf(err) == errs.SyncAuthFailed || errs.CodeOf(err) == errs.SyncRejected {
			return nil, errs.Wrap(errs.SyncEnrollment, "The organization service refused the enrollment invitation.", err)
		}
		return nil, err
	}
	return &out, nil
}

// Latest asks which policy is current.
func (c *Client) Latest(ctx context.Context) (*LatestPolicy, error) {
	var out LatestPolicy
	return &out, c.do(ctx, "GET", "/sync/v1/policy/latest", c.Credential, "", nil, &out)
}

// Policy retrieves one bundle.
func (c *Client) Policy(ctx context.Context, id string) (*PolicyEnvelope, error) {
	var out PolicyEnvelope
	return &out, c.do(ctx, "GET", "/sync/v1/policy/"+url.PathEscape(id), c.Credential, "", nil, &out)
}

// PolicyAck reports the outcome of a policy delivery.
type PolicyAck struct {
	MachineID string `json:"machine_id"`
	Sequence  int64  `json:"sequence"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
}

func (c *Client) AcknowledgePolicy(ctx context.Context, a PolicyAck) error {
	return c.do(ctx, "POST", "/sync/v1/policy/acknowledge", c.Credential, "", a, nil)
}

// AuditBatch is the audit.upload request (§15.3).
type AuditBatch struct {
	BatchID       string           `json:"batch_id"`
	FirstSequence int64            `json:"first_sequence"`
	LastSequence  int64            `json:"last_sequence"`
	Events        []map[string]any `json:"events"`
}

// AuditAck is the durable acknowledgment (§15.4).
type AuditAck struct {
	BatchID              string           `json:"batch_id"`
	AcceptedEventIDs     []string         `json:"accepted_event_ids"`
	RejectedEvents       []map[string]any `json:"rejected_events"`
	HighestContiguousSeq int64            `json:"highest_contiguous_sequence"`
	DurablyStored        bool             `json:"durably_stored"`
	SubscriptionState    string           `json:"subscription_state"`
}

// UploadAudit sends a batch. The idempotency key is derived from the batch
// range, so a retry after a lost answer is recognized as the same batch.
func (c *Client) UploadAudit(ctx context.Context, b AuditBatch) (*AuditAck, error) {
	var out AuditAck
	return &out, c.do(ctx, "POST", "/sync/v1/audit/batch", c.Credential, b.BatchID, b, &out)
}

// Heartbeat reports connectivity and state.
type Heartbeat struct {
	MachineID          string `json:"machine_id"`
	CoreVersion        string `json:"core_version"`
	PolicySequence     int64  `json:"policy_sequence"`
	AuditAckedSequence int64  `json:"audit_acked_sequence"`
}

type HeartbeatAck struct {
	SubscriptionState string `json:"subscription_state"`
}

func (c *Client) Heartbeat(ctx context.Context, h Heartbeat) (*HeartbeatAck, error) {
	var out HeartbeatAck
	return &out, c.do(ctx, "POST", "/sync/v1/heartbeat", c.Credential, "", h, &out)
}

// Health states a machine reports about itself (§16). Dashboard derives
// Unknown and Offline from silence; Core never reports them.
const (
	HealthHealthy   = "healthy"
	HealthDegraded  = "degraded"
	HealthUnhealthy = "unhealthy"
)

// HealthReport is the /sync/v1/health body. It carries counters and codes
// only: never prompts, conversations, secrets or other local activity.
type HealthReport struct {
	MachineID        string   `json:"machine_id"`
	ReportedAt       string   `json:"reported_at"`
	Status           string   `json:"status"`
	Reasons          []string `json:"reasons"`
	CoreVersion      string   `json:"core_version"`
	OS               string   `json:"os"`
	Arch             string   `json:"arch"`
	PolicySequence   int64    `json:"policy_sequence"`
	PolicyGeneration int64    `json:"policy_generation"`
	LastVerifiedAt   *string  `json:"last_policy_verified_at"`
	PolicyFresh      bool     `json:"policy_fresh"`
	AuditQueueDepth  int64    `json:"audit_queue_depth"`
	SyncFailures     int64    `json:"sync_consecutive_failures"`
	LastSyncAt       *string  `json:"last_sync_at"`
	LastErrorCode    *string  `json:"last_error_code"`
	LastRemoteCode   *string  `json:"last_remote_code"`
	DatabaseOK       bool     `json:"database_ok"`
}

func (c *Client) ReportHealth(ctx context.Context, h HealthReport) error {
	return c.do(ctx, "POST", "/sync/v1/health", c.Credential, "", h, nil)
}

// Recovery states a machine reports about itself (R-26, CORE API 7.1).
const (
	RecoveryHealthy    = "healthy"
	RecoveryDegraded   = "degraded"
	RecoveryUnhealthy  = "unhealthy"
	RecoveryRequired   = "recovery_required"
	RecoveryValidation = "recovery_validation"
)

// RecoveryReport is the /sync/v1/recovery/status body (R-26).
type RecoveryReport struct {
	MachineID        string   `json:"machine_id"`
	ReportedAt       string   `json:"reported_at"`
	State            string   `json:"state"`
	Reasons          []string `json:"reasons"`
	CoreVersion      string   `json:"core_version"`
	PolicySequence   int64    `json:"policy_sequence"`
	LastVerifiedAt   *string  `json:"last_policy_verified_at"`
	PolicyRollback   bool     `json:"policy_rollback"`
	RestoreCompleted *string  `json:"restore_completed_at"`
	RestoreSource    *string  `json:"restore_source"`
	AuditQueueDepth  int64    `json:"audit_queue_depth"`
	SyncFailures     int64    `json:"sync_consecutive_failures"`
	LastErrorCode    *string  `json:"last_error_code"`
	LastRemoteCode   *string  `json:"last_remote_code"`
	ResyncRequired   bool     `json:"resync_required"`
}

func (c *Client) ReportRecovery(ctx context.Context, r RecoveryReport) error {
	return c.do(ctx, "POST", "/sync/v1/recovery/status", c.Credential, "", r, nil)
}

// maxPackageBytes bounds a package download: the platform maximum package
// size (RPS §3.3). The JSON limit of do does not apply to archive bytes.
const maxPackageBytes = 512 << 20

// FetchPackage downloads an organization package from the vault (R-25). The
// answer is the raw archive, not JSON, so it does not go through do.
func (c *Client) FetchPackage(ctx context.Context, sha256 string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.BaseURL+"/sync/v1/packages/"+sha256, nil)
	if err != nil {
		return nil, errs.Wrap(errs.SyncRejected, "The request cannot be built.", err)
	}
	if c.Credential != "" {
		req.Header.Set("Authorization", "Bearer "+c.Credential)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, errs.Wrap(errs.SyncUnavailable, "The organization service cannot be reached.", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPackageBytes+1))
	if err != nil || len(data) > maxPackageBytes {
		return nil, errs.New(errs.SyncUnavailable, "The organization service answer is unreadable or too large.")
	}
	if resp.StatusCode/100 != 2 {
		return nil, serverError(resp, data)
	}
	return data, nil
}
