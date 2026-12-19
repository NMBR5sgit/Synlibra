package api

import (
	"context"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Feature identifiers advertised only when their methods are registered.
const (
	FeatureSystem = "system.core"
)

// Timeouts (API spec §18).
const (
	TimeoutHealth    = 2 * time.Second
	TimeoutRetrieval = 5 * time.Second
	TimeoutMutation  = 10 * time.Second
	// TimeoutPackage covers package validation, import, export and transfer
	// finishing (API §18: package validation 60 s).
	TimeoutPackage = 60 * time.Second
)

type helloParams struct {
	SupportedProtocolVersions []string `json:"supported_protocol_versions"`
	ClientName                string   `json:"client_name"`
	ClientVersion             string   `json:"client_version"`
	SupportedFeatures         []string `json:"supported_features"`
}

// HelloResult is the system.hello data object (§4).
type HelloResult struct {
	CoreVersion             string   `json:"core_version"`
	SelectedProtocolVersion string   `json:"selected_protocol_version"`
	SupportedFeatures       []string `json:"supported_features"`
	MaximumRequestBytes     uint32   `json:"maximum_request_bytes"`
	MaximumResponseBytes    uint32   `json:"maximum_response_bytes"`
	MaximumTransferBytes    int64    `json:"maximum_transfer_bytes"`
	SessionID               string   `json:"session_id"`
}

func validLabel(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (s *Server) registerSystem() {
	s.Register(&Method{Public: true, Name: "system.hello", PreHello: true, AllowedInRecovery: true, Timeout: TimeoutHealth, Fn: s.hello})
	s.Register(&Method{Public: true, Name: "system.health", Feature: FeatureSystem, AllowedInRecovery: true, Timeout: TimeoutHealth, Fn: s.health})
	s.Register(&Method{Public: true, Name: "system.capabilities", Feature: FeatureSystem, AllowedInRecovery: true, Timeout: TimeoutHealth, Fn: s.capabilities})
}

func (s *Server) hello(_ context.Context, sess *Session, req *protocol.Request) (any, error) {
	if sess.Negotiated {
		return nil, errs.New(errs.APIInvalidRequest, "system.hello was already called on this connection.").
			WithDetails(map[string]any{"reason": "already_negotiated"})
	}
	var p helloParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	if len(p.SupportedProtocolVersions) == 0 || len(p.SupportedProtocolVersions) > 16 {
		return nil, errs.New(errs.APIInvalidRequest, "").WithDetails(map[string]any{"reason": "invalid_value", "field": "supported_protocol_versions"})
	}
	if !validLabel(p.ClientName, 128) || !validLabel(p.ClientVersion, 64) || len(p.SupportedFeatures) > 128 {
		return nil, errs.New(errs.APIInvalidRequest, "").WithDetails(map[string]any{"reason": "invalid_value", "field": "client_name"})
	}
	selected := ""
	for _, ours := range protocol.SupportedVersions {
		for _, theirs := range p.SupportedProtocolVersions {
			if ours == theirs {
				selected = ours
				break
			}
		}
		if selected != "" {
			break
		}
	}
	if selected == "" {
		sess.closeAfter = true
		return nil, errs.New(errs.APIVersionUnsupported, "").
			WithDetails(map[string]any{"supported_protocol_versions": protocol.SupportedVersions})
	}
	if req.ProtocolVersion != selected {
		// The envelope must already speak the version being selected.
		sess.closeAfter = true
		return nil, errs.New(errs.APIVersionUnsupported, "The envelope protocol_version is not supported.").
			WithDetails(map[string]any{"supported_protocol_versions": protocol.SupportedVersions})
	}
	sess.Negotiated, sess.Version = true, selected
	sess.ClientName, sess.ClientVersion, sess.ClientFeatures = p.ClientName, p.ClientVersion, p.SupportedFeatures
	lim := s.deps.Limits
	return HelloResult{CoreVersion: s.deps.CoreVersion, SelectedProtocolVersion: selected, SupportedFeatures: s.Features(),
		MaximumRequestBytes: lim.MaxRequestBytes, MaximumResponseBytes: lim.MaxResponseBytes,
		MaximumTransferBytes: lim.MaxTransferBytes, SessionID: sess.ID}, nil
}

type emptyParams struct{}

// HealthResult is the system.health data object (§7.1). Reasons carry codes
// and check names only, never content or paths.
type HealthResult struct {
	Status          string         `json:"status"`
	Database        map[string]any `json:"database"`
	BlobStore       map[string]any `json:"blob_store"`
	Policy          map[string]any `json:"policy"`
	DegradedReasons []HealthReason `json:"degraded_reasons"`
	CheckedAt       string         `json:"checked_at"`
}

// HealthReason is one degraded/recovery reason.
type HealthReason struct {
	Check    string `json:"check"`
	Code     string `json:"code"`
	Severity string `json:"severity"`
}

func (s *Server) health(ctx context.Context, _ *Session, req *protocol.Request) (any, error) {
	if err := protocol.DecodeParams(req.Params, &emptyParams{}); err != nil {
		return nil, err
	}
	rep := s.deps.Health()
	res := HealthResult{Status: rep.State, DegradedReasons: []HealthReason{}, CheckedAt: rep.CheckedAt}
	dbState, blobState := storage.HealthOK, storage.HealthOK
	worse := func(cur, sev string) string {
		if cur == storage.HealthRecoveryRequired || sev == storage.HealthRecoveryRequired {
			return storage.HealthRecoveryRequired
		}
		return storage.HealthDegraded
	}
	for _, p := range rep.Problems {
		res.DegradedReasons = append(res.DegradedReasons, HealthReason{Check: p.Check, Code: p.Code, Severity: p.Severity})
		if p.Check == "blobs" {
			blobState = worse(blobState, p.Severity)
		} else {
			dbState = worse(dbState, p.Severity)
		}
	}
	v, err := s.deps.DB.SchemaVersion(ctx)
	if err != nil {
		dbState = "unhealthy"
		res.Status = "unhealthy"
		res.DegradedReasons = append(res.DegradedReasons, HealthReason{Check: "database", Code: string(errs.CodeOf(err)), Severity: "unhealthy"})
	}
	res.Database = map[string]any{"status": dbState, "schema_version": v}
	res.BlobStore = map[string]any{"status": blobState}
	// Health must distinguish policy currency (API §7.1), so the policy
	// section is derived from stored state instead of being hardcoded.
	res.Policy = s.policyHealth(ctx)
	return res, nil
}

// policyHealth derives the policy section of system.health from local state.
// It reports only what the machine can prove: an unenrolled machine has no
// policy configured; an enrolled machine with a current freshness deadline is
// active; one past its deadline is stale; a terminated subscription means the
// policy no longer applies (expired). An unreadable database leaves the
// section not_configured; the database check already reports unhealthy.
func (s *Server) policyHealth(ctx context.Context) map[string]any {
	q := s.deps.DB.Read()
	ps, err := q.GetPolicyState(ctx)
	if err != nil || ps == nil || ps.OrganizationID == nil {
		return map[string]any{"status": "not_configured", "last_verified_at": nil}
	}
	status := "active"
	if ps.FreshnessDeadline == nil {
		status = "stale"
	} else if d, perr := clock.ParseStrict(*ps.FreshnessDeadline); perr != nil || !s.deps.DB.Clock().Now().Before(d) {
		status = "stale"
	}
	if ss, serr := q.GetSyncState(ctx); serr == nil && ss.SubscriptionState == "terminated" {
		status = "expired"
	}
	return map[string]any{"status": status, "last_verified_at": ps.LastVerifiedAt}
}

// CapabilitiesResult is the system.capabilities data object (§7.2).
type CapabilitiesResult struct {
	CoreVersion               string   `json:"core_version"`
	SupportedProtocolVersions []string `json:"supported_protocol_versions"`
	SupportedResourceTypes    []string `json:"supported_resource_types"`
	MatchingLanguageVersions  []string `json:"supported_matching_language_versions"`
	SupportedPackageFormats   []string `json:"supported_package_formats"`
	SupportedFeatures         []string `json:"supported_features"`
	Methods                   []string `json:"methods"`
	MaximumRequestBytes       uint32   `json:"maximum_request_bytes"`
	MaximumResponseBytes      uint32   `json:"maximum_response_bytes"`
	MaximumTransferBytes      int64    `json:"maximum_transfer_bytes"`
	SchemaVersion             int      `json:"schema_version"`
}

// Capability lists filled by later phases through Deps hooks. Empty lists
// mean "not supported yet" (never advertised speculatively).
func (s *Server) capabilities(ctx context.Context, _ *Session, req *protocol.Request) (any, error) {
	if err := protocol.DecodeParams(req.Params, &emptyParams{}); err != nil {
		return nil, err
	}
	v, err := s.deps.DB.SchemaVersion(ctx)
	if err != nil {
		return nil, err
	}
	lim := s.deps.Limits
	nz := func(a []string) []string {
		if a == nil {
			return []string{}
		}
		return a
	}
	return CapabilitiesResult{CoreVersion: s.deps.CoreVersion, SupportedProtocolVersions: protocol.SupportedVersions,
		SupportedResourceTypes: nz(s.deps.ResourceTypes), MatchingLanguageVersions: nz(s.deps.MatchingVersions),
		SupportedPackageFormats: nz(s.deps.PackageFormats), SupportedFeatures: s.Features(), Methods: s.Methods(),
		MaximumRequestBytes: lim.MaxRequestBytes, MaximumResponseBytes: lim.MaxResponseBytes,
		MaximumTransferBytes: lim.MaxTransferBytes, SchemaVersion: v}, nil
}
