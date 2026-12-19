package errs

import "sort"

// Def is a registry entry.
type Def struct {
	Code      Code
	Meaning   string
	Retryable bool
	// Conditional marks registry entries whose retryability depends on the
	// situation (API spec §19 "Conditional"); Retryable is the default.
	Conditional bool
}

// Registered codes. Sources: Core API spec §19 (canonical), Core DB spec §17,
// and WIRE spec §27 codes mapped to the dotted style (docs/SPEC_RECONCILIATION.md R-01).
const (
	APIInvalidRequest       Code = "CORE.API.INVALID_REQUEST"
	APIVersionUnsupported   Code = "CORE.API.VERSION_UNSUPPORTED"
	APIMethodNotFound       Code = "CORE.API.METHOD_NOT_FOUND"
	APIFeatureUnavailable   Code = "CORE.API.FEATURE_UNAVAILABLE"
	APIMessageTooLarge      Code = "CORE.API.MESSAGE_TOO_LARGE"
	APIAuthenticationFailed Code = "CORE.API.AUTHENTICATION_FAILED"
	APIAgentNotRegistered   Code = "CORE.API.AGENT_NOT_REGISTERED"
	APIAgentRevoked         Code = "CORE.API.AGENT_REVOKED"
	APIIdempotencyConflict  Code = "CORE.API.IDEMPOTENCY_CONFLICT"
	APIBusy                 Code = "CORE.API.BUSY"
	APITimeout              Code = "CORE.API.TIMEOUT"
	APICancelled            Code = "CORE.API.CANCELLED"
	APIHelloRequired        Code = "CORE.API.HELLO_REQUIRED"

	PermissionDenied      Code = "CORE.PERMISSION.DENIED"
	PermissionScopeDenied Code = "CORE.PERMISSION.SCOPE_DENIED"

	ResourceNotFound          Code = "CORE.RESOURCE.NOT_FOUND"
	ResourceRevisionNotFound  Code = "CORE.RESOURCE.REVISION_NOT_FOUND"
	ResourceRevisionConflict  Code = "CORE.RESOURCE.REVISION_CONFLICT"
	ResourceInvalidContent    Code = "CORE.RESOURCE.INVALID_CONTENT"
	ResourceInvalidState      Code = "CORE.RESOURCE.INVALID_STATE"
	ResourceDependencyFailure Code = "CORE.RESOURCE.DEPENDENCY_FAILURE"
	ResourceDependencyCycle   Code = "CORE.RESOURCE.DEPENDENCY_CYCLE"
	ResourceIdentityConflict  Code = "CORE.RESOURCE.IDENTITY_CONFLICT"
	ResourceQuarantined       Code = "CORE.RESOURCE.QUARANTINED"

	RuleEvaluationIncomplete Code = "CORE.RULE.EVALUATION_INCOMPLETE"
	RuleConflict             Code = "CORE.RULE.CONFLICT"
	RuleContextCapacity      Code = "CORE.RULE.CONTEXT_CAPACITY"
	RuleInvalidCondition     Code = "CORE.RULE.INVALID_CONDITION"

	PolicyInvalid          Code = "CORE.POLICY.INVALID"
	PolicyStale            Code = "CORE.POLICY.STALE"
	PolicyInvalidSignature Code = "CORE.POLICY.INVALID_SIGNATURE"
	PolicyRollbackRejected Code = "CORE.POLICY.ROLLBACK_REJECTED"
	PolicyActivationFailed Code = "CORE.POLICY.ACTIVATION_FAILED"
	PolicyScopeMismatch    Code = "CORE.POLICY.SCOPE_MISMATCH"
	PolicyRejected         Code = "CORE.POLICY.REJECTED"
	PolicyNotEnrolled      Code = "CORE.POLICY.NOT_ENROLLED"

	SyncUnavailable Code = "CORE.SYNC.UNAVAILABLE"
	SyncRejected    Code = "CORE.SYNC.REJECTED"
	SyncAuthFailed  Code = "CORE.SYNC.AUTH_FAILED"
	SyncEnrollment  Code = "CORE.SYNC.ENROLLMENT_INVALID"
	SyncBackoff     Code = "CORE.SYNC.BACKOFF"

	AckRequired Code = "CORE.ACK.REQUIRED"
	AckInvalid  Code = "CORE.ACK.INVALID"

	BlobMissing Code = "CORE.BLOB.MISSING"
	BlobCorrupt Code = "CORE.BLOB.CORRUPT"

	TransferExpired      Code = "CORE.TRANSFER.EXPIRED"
	TransferInvalidChunk Code = "CORE.TRANSFER.INVALID_CHUNK"
	TransferNotFound     Code = "CORE.TRANSFER.NOT_FOUND"
	TransferTooLarge     Code = "CORE.TRANSFER.TOO_LARGE"
	// StorageQuotaExceeded: the organization's storage restriction (R-28) would be exceeded.
	StorageQuotaExceeded Code = "CORE.STORAGE.QUOTA_EXCEEDED"
	TransferIncomplete   Code = "CORE.TRANSFER.INCOMPLETE"
	TransferDigest       Code = "CORE.TRANSFER.DIGEST_MISMATCH"

	PackageInvalid          Code = "CORE.PACKAGE.INVALID"
	PackageUntrusted        Code = "CORE.PACKAGE.UNTRUSTED"
	PackageActivationFailed Code = "CORE.PACKAGE.ACTIVATION_FAILED"

	DBNotInitialized    Code = "CORE.DB.NOT_INITIALIZED"
	DBSchemaUnsupported Code = "CORE.DB.SCHEMA_UNSUPPORTED"
	DBMigrationFailed   Code = "CORE.DB.MIGRATION_FAILED"
	DBIntegrityFailure  Code = "CORE.DB.INTEGRITY_FAILURE"
	DBForeignKeyFailure Code = "CORE.DB.FOREIGN_KEY_FAILURE"
	DBBusy              Code = "CORE.DB.BUSY"
	DBIOFailure         Code = "CORE.DB.IO_FAILURE"
	DBBackupFailed      Code = "CORE.DB.BACKUP_FAILED"
	DBRestoreFailed     Code = "CORE.DB.RESTORE_FAILED"
	DBLocked            Code = "CORE.DB.LOCKED"

	ConfigInvalid Code = "CORE.CONFIG.INVALID"

	SystemDegraded         Code = "CORE.SYSTEM.DEGRADED"
	SystemRecoveryRequired Code = "CORE.SYSTEM.RECOVERY_REQUIRED"
	SystemInternal         Code = "CORE.SYSTEM.INTERNAL"
	SystemShuttingDown     Code = "CORE.SYSTEM.SHUTTING_DOWN"
	SystemEndpointInUse    Code = "CORE.SYSTEM.ENDPOINT_IN_USE"
)

var registry = map[Code]Def{}

func reg(c Code, meaning string, retryable, conditional bool) {
	registry[c] = Def{Code: c, Meaning: meaning, Retryable: retryable, Conditional: conditional}
}

func init() {
	reg(APIInvalidRequest, "Invalid envelope or parameters.", false, false)
	reg(APIVersionUnsupported, "No compatible protocol version.", false, false)
	reg(APIMethodNotFound, "Unknown method.", false, false)
	reg(APIFeatureUnavailable, "Feature not supported.", false, false)
	reg(APIMessageTooLarge, "Request exceeds size limit.", false, false)
	reg(APIAuthenticationFailed, "Connection identity invalid.", false, false)
	reg(APIAgentNotRegistered, "Agent instance not registered.", false, false)
	reg(APIAgentRevoked, "Agent registration revoked.", false, false)
	reg(APIIdempotencyConflict, "Idempotency key reused with a different request.", false, false)
	reg(APIBusy, "Temporary resource contention.", true, false)
	reg(APITimeout, "Request timed out.", true, false)
	reg(APICancelled, "Operation cancelled.", false, false)
	reg(APIHelloRequired, "system.hello must be the first request on a connection.", false, false)

	reg(PermissionDenied, "The operation is not authorized.", false, false)
	reg(PermissionScopeDenied, "Resource outside permitted scope.", false, false)

	reg(ResourceNotFound, "Resource unavailable.", false, false)
	reg(ResourceRevisionNotFound, "Revision unavailable.", false, false)
	reg(ResourceRevisionConflict, "Expected revision mismatch.", false, false)
	reg(ResourceInvalidContent, "Resource failed validation.", false, false)
	reg(ResourceInvalidState, "Lifecycle transition is invalid.", false, false)
	reg(ResourceDependencyFailure, "Required dependency unavailable.", false, true)
	reg(ResourceDependencyCycle, "Dependency cycle.", false, false)
	reg(ResourceIdentityConflict, "Identity conflict.", false, false)
	reg(ResourceQuarantined, "Resource quarantined.", false, false)

	reg(RuleEvaluationIncomplete, "Evaluation could not establish completeness.", false, false)
	reg(RuleConflict, "Contradictory rules.", false, false)
	reg(RuleContextCapacity, "Mandatory content exceeds budget.", false, false)
	reg(RuleInvalidCondition, "Invalid matching condition.", false, false)

	reg(PolicyInvalid, "Active policy invalid.", false, false)
	reg(PolicyStale, "Policy freshness deadline exceeded.", false, false)
	reg(PolicyInvalidSignature, "Policy signature invalid.", false, false)
	reg(PolicyRollbackRejected, "Policy sequence rollback rejected.", false, false)
	reg(PolicyActivationFailed, "Policy could not activate atomically.", false, true)
	reg(PolicyScopeMismatch, "Policy scope does not apply to this machine or tenant.", false, false)
	reg(PolicyRejected, "Organizational policy prohibits operation.", false, false)
	reg(PolicyNotEnrolled, "Machine is not enrolled.", false, false)
	reg(SyncUnavailable, "Organization service unreachable or failing; retry with backoff.", true, false)
	reg(SyncRejected, "Organization service rejected the request.", false, false)
	reg(SyncAuthFailed, "Machine credential rejected by the organization service.", false, false)
	reg(SyncEnrollment, "Enrollment invitation is invalid, expired or already used.", false, false)
	reg(SyncBackoff, "Synchronization is waiting out a backoff interval.", true, false)

	reg(AckRequired, "Required acknowledgment pending.", false, false)
	reg(AckInvalid, "Acknowledgment evidence invalid.", false, false)

	reg(BlobMissing, "Referenced content missing.", false, false)
	reg(BlobCorrupt, "Content verification failed.", false, false)

	reg(TransferExpired, "Transfer expired.", false, false)
	reg(TransferInvalidChunk, "Chunk invalid or out of order.", false, true)
	reg(TransferNotFound, "Transfer not found.", false, false)
	reg(TransferTooLarge, "Transfer exceeds limits.", false, false)
	reg(StorageQuotaExceeded, "Local storage would exceed the organization's limit.", false, false)
	reg(TransferIncomplete, "Transfer incomplete.", false, false)
	reg(TransferDigest, "Transfer digest mismatch.", false, false)

	reg(PackageInvalid, "Package validation failed.", false, false)
	reg(PackageUntrusted, "Package lacks required trust.", false, false)
	reg(PackageActivationFailed, "Package activation failed.", false, true)

	reg(DBNotInitialized, "Database is not initialized.", false, false)
	reg(DBSchemaUnsupported, "Unsupported database schema.", false, false)
	reg(DBMigrationFailed, "Migration failed.", false, false)
	reg(DBIntegrityFailure, "Database integrity check failed.", false, false)
	reg(DBForeignKeyFailure, "Foreign-key violation.", false, false)
	reg(DBBusy, "Database remained busy beyond configured timeout.", true, false)
	reg(DBIOFailure, "Filesystem or database I/O failure.", false, true)
	reg(DBBackupFailed, "Backup could not be completed.", false, false)
	reg(DBRestoreFailed, "Restore validation or operation failed.", false, false)
	reg(DBLocked, "Database is owned by another Core process.", false, false)

	reg(ConfigInvalid, "Configuration invalid.", false, false)

	reg(SystemDegraded, "Core is operating in a restricted state.", false, true)
	reg(SystemRecoveryRequired, "Recovery is required.", false, false)
	reg(SystemInternal, "Unexpected internal failure.", false, false)
	reg(SystemShuttingDown, "Core is shutting down.", true, false)
	reg(SystemEndpointInUse, "IPC endpoint already in use.", false, false)
}

// Lookup returns the registry definition; unknown codes map to SystemInternal.
func Lookup(c Code) Def {
	if d, ok := registry[c]; ok {
		return d
	}
	return registry[SystemInternal]
}

// Registered reports whether c is in the registry.
func Registered(c Code) bool { _, ok := registry[c]; return ok }

// All returns all registry entries sorted by code.
func All() []Def {
	out := make([]Def, 0, len(registry))
	for _, d := range registry {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}
