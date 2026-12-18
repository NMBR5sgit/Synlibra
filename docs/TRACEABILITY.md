# Requirements traceability matrix

Requirement → spec source → implementation → verifying tests. Status values:
**Done** (implemented + tested), **Partial**, **Planned** (phase).

## Product invariants

| ID | Requirement | Source | Implementation | Tests | Status |
|---|---|---|---|---|---|
| INV-1 | Exactly two tiers: Tier 1 always injected, Tier 2 searched/matched | MATCH §3.2, §8-9 | `resource_index.tier CHECK (1,2)`; retrieval in Phase 7 | Phase 7 | Partial |
| INV-2 | Tier 1 never silently trimmed | MATCH §8 | Phase 7 (`incomplete` + warning) | Phase 7 | Planned |
| INV-3 | Tier independent of type/category | Handoff, R-10 | `retrieval_json` per revision, separate `category` column | Phase 5 | Partial |
| INV-4 | Untrusted content cannot self-elevate to Tier 1 | R-10, AUTHZ trust | Phase 5 validation | Phase 5 | Planned |
| INV-5 | Context efficiency measured (tokens, latency, bytes) | Handoff §38+ | Phase 7/12 benchmarks | Phase 7/12 | Planned |
| INV-6 | No dependency on the Standing Rules Database | Instructions | `go.mod` has no such module | `internal/archtest` (imports) | Done |

## Storage (DB spec)

| ID | Requirement | Source | Implementation | Tests | Status |
|---|---|---|---|---|---|
| DB-1 | WAL, `synchronous=FULL`, FK on every connection, busy timeout | DB §3, §6 | `storage/db.go` `dsn`, `checkConnection` | `TestForeignKeysOnEveryConnection`, `TestBusyTimeoutAcrossProcesses` | Done |
| DB-2 | Never silently create a missing DB | DB §3 | `Options.Create` | `TestMissingDatabaseNotSilentlyCreated`, `TestInitReopenAndLock` | Done |
| DB-3 | Checksummed, transactional migrations; refuse newer schema | DB §7 | `storage/migrate.go` | `TestChecksumMismatchDetected`, `TestUnsupportedNewerSchema`, `TestMigrationUpgradeBacksUpAndFailureRollsBack` | Done |
| DB-4 | Verified backup before migration | DB §7, §12 | `backupBeforeMigration` (VACUUM INTO + integrity check) | `TestMigrationUpgradeBacksUpAndFailureRollsBack` | Done |
| DB-5 | Revisions immutable; resources tombstoned | DB §4.6-4.7 | triggers `trg_revisions_*`, `trg_resources_no_delete` | `TestResourceLifecycleAndRevisions` | Done |
| DB-6 | Current revision belongs to the same resource | DB §4.6 | composite FK `(id, current_revision_id)` | `TestResourceLifecycleAndRevisions` | Done |
| DB-7 | Active resource requires a revision | DB §4.6 | trigger `trg_resources_active_needs_revision` | `TestActiveRequiresRevision` | Done |
| DB-8 | Optimistic concurrency on revision updates | DB §6, API §16 | `SetCurrentRevision` with expected prev | `TestResourceLifecycleAndRevisions` | Done |
| DB-9 | Collection/membership cycles rejected | DB §4.3, §4.12 | recursive CTE triggers | `TestCollectionCycleAndDependencies`, `TestMembershipCycleAndSystemPrincipal` | Done |
| DB-10 | Missing dependencies reportable (no FK on target) | DB §4.11 | `resource_dependencies` | `TestCollectionCycleAndDependencies` | Done |
| DB-11 | Append-only, hash-chained audit; no secrets in details | DB §9, AUTHZ §14.3 | `storage/audit.go`, triggers | `TestAuditAppendOnlyAndChain`, `TestAuditRejectsSecrets` | Done |
| DB-12 | Change log only for committed transactions | DB §8 | `change_log` in the same tx | `TestFailedTxEmitsNoChange` | Done |
| DB-13 | Content-addressed blobs; temp → fsync → verify → rename; no overwrite of a corrupt blob | DB §10 | `storage/blobs` | `TestPutReadVerifyDedup`, `TestHashAndSizeMismatch`, `TestCorruptionDetectedAndNotOverwritten`, `TestConcurrentIdenticalPuts` | Done |
| DB-14 | Blob path never derived from caller names | DB §10, SECURITY | `RelPath` validates digest | `TestMissingAndInvalidDigest` | Done |
| DB-15 | Blob GC only for pending_delete and unreferenced | DB §10 | `DeleteBlobRecord` | `TestBlobRecordsAndGC` | Done |
| DB-16 | Blob/DB reconciliation: missing, corrupt, orphan, abandoned temp; explicit states + audit | DB §10 | `storage/integrity.go` `checkBlobs` | `TestIntegrityMissingCorruptOrphanTemp`, `TestIntegrityHealthy` | Done |
| DB-18 | Startup checks with named degraded/recovery state | DB §13 | `CheckIntegrity`, `core.Open` → `Instance.Health` | `TestIntegrityAuditAndPolicyProblems`, `TestIntegrityForeignKeyViolationReportedNotFatal` | Done |
| DB-19 | Consistent backup (DB snapshot + blobs) with verification | DB §12 | `core/backup.go`, CLI `backup`/`verify-backup` | `TestBackupRoundTripAndTamper`, `TestCLILifecycle` | Done |
| DB-20 | Restore through recovery validation | DB §12 | Phase 8 | — | Planned |
| DB-21 | Audit/state change atomic, survives crash | DB §6, §9 | single `WithTx` per mutation | `TestCrashDuringWrites` | Done |
| DB-17 | Policy sequence anti-rollback | DB §4.15, Dashboard | trigger `trg_policy_state_no_rollback` | `TestPolicyStateNoRollback` | Done |

## Local IPC and API foundation (API)

| ID | Requirement | Source | Implementation | Tests | Status |
|---|---|---|---|---|---|
| API-1 | Local-only transport: Windows named pipe, Unix socket; no TCP | API §2.1 | `internal/ipc` | `TestNoNetworkListeners` (AST guard, probe-verified), `TestListenAcceptPeerIdentity` | Done |
| API-2 | Pipe ACL: protected DACL, deny network, owner + SYSTEM only; remote clients rejected | API §2.3 | `pipeSDDL`, go-winio `PIPE_REJECT_REMOTE_CLIENTS` | `TestPipeDACL` (reads live DACL) | Done |
| API-3 | Socket ACL: 0700 real owned dir, 0600 socket, no symlinks, never delete non-sockets | API §2.3 | `secureDir`, `Listen` (unix) | `TestSocketPermissions`, `TestSocketRefusesUnsafePaths` (Linux CI) | Done (CI) |
| API-4 | OS peer identity: pipe client PID → token SID (PID pinned) / SO_PEERCRED / LOCAL_PEERCRED; fail closed elsewhere | API §5.1 | `pipeListener.Accept`, `peerCred` | `TestListenAcceptPeerIdentity`, `TestPeerNotAllowedRejected` | Done |
| API-5 | Endpoint squatting/replacement refused; client verifies server identity | API §2.3, §24 | `ErrEndpointInUse`, `Dial` server SID/uid check | `TestEndpointInUse`, `TestSmokeBinary` (second Core → `CORE.SYSTEM.ENDPOINT_IN_USE`) | Done |
| API-6 | Framing: 4-byte BE length, zero rejected, 1 MiB / 4 MiB, no oversize allocation, close on violation | API §3.4 | `ipc.ReadFrameFunc`/`WriteFrame` | `TestFramingRejections`, `TestFramingViolationsCloseConnection` | Done |
| API-7 | Strict envelope: unknown/missing fields, dup keys, depth 64, UTF-8, UUIDv7 IDs, method syntax; request_id echoed when identifiable | API §3.1-3.3 | `protocol.DecodeRequest` | `TestMalformedRequests`, `TestEnvelopeSchemaMatchesDecoder` | Done |
| API-8 | `system.hello` first; version negotiation, close on no common version; features advertised only when implemented | API §4 | `api.hello`, `Server.Features` | `TestHelloNegotiation`, `TestHelloRequiredAndUnknownMethod`, `TestVersionUnsupportedClosesConnection` | Done |
| API-9 | Identity bound to session from transport only; unenrolled/disabled/wrong-type principals rejected | API §5.1, §5.4 | `Server.authenticate`, `Session` | `TestAuthentication` | Done |
| API-10 | `system.health` distinguishes DB / blob / policy; no content in reasons; works in recovery | API §7.1 | `api.health` | `TestHealthAndCapabilities`, `TestRecoveryRequiredBlocksNonSystemMethods` | Done |
| API-11 | `system.capabilities` without secrets/config | API §7.2 | `api.capabilities` | `TestHealthAndCapabilities` | Done |
| API-12 | Timeouts (2 s health / 5 s retrieval / 10 s mutation), idle and per-frame timeouts | API §18 | `Method.Timeout`, `Limits` | `TestHandlerFailureModes`, `TestDisconnectAndTimeouts` | Done |
| API-13 | Response over limit → `CORE.API.MESSAGE_TOO_LARGE`; panics and plain errors → `CORE.SYSTEM.INTERNAL` with no leak | API §18-19 | `writeResponse`, `safeCall`, `ErrorFrom` | `TestHandlerFailureModes`, `TestErrorFromNeverLeaks` | Done |
| API-14 | Connection limit → retryable `CORE.API.BUSY` | API §18 | `Server.Serve` | `TestMaxConnectionsBusy` | Done |
| API-15 | Graceful shutdown: in-flight requests finish, idle connections close, endpoint removed | API §18, Handoff §26 | `Server.shutdown` | `TestShutdownDrainsInFlight` | Done |
| API-16 | Request logging: request/session/agent IDs, method, result code, duration; no params | API §22 | `handleFrame` | covered by logging redaction tests | Done |
| API-17 | Schemas under `schemas/api/1.0` kept in sync with code | API §6, CONTRACTS | `schemas/api/1.0/*` | `TestMethodSchemasMatchImplementation`, `TestErrorsSchemaMatchesRegistry` (golden) | Done |
| API-18 | Agent registration, capability levels, idempotency | API §5.2-5.4, §17 | Phase 4/8/9 | — | Planned |

## Authorization (AUTHZ)

| ID | Requirement | Source | Implementation | Tests | Status |
|---|---|---|---|---|---|
| AZ-1 | Positive grants only; immutable except revocation; no deletion | AUTHZ §5.1, R-02 | `permission_grants` + triggers | `TestGrantsImmutableRevocableCascade` | Done |
| AZ-2 | Revoking an authority grant revokes derived grants | AUTHZ §15 | `RevokeDependentGrants` | `TestGrantsImmutableRevocableCascade` | Done |
| AZ-3 | Decision procedure, permission registry, generations | AUTHZ §5.2, §11 | Phase 4 | Phase 4 | Planned |
| AZ-4 | System principal cannot be removed | AUTHZ §3 | trigger | `TestMembershipCycleAndSystemPrincipal` | Done |
| AZ-5 | Non-readable resources return NOT_FOUND | R-08 | Phase 4/5 | Phase 4/5 | Planned |

## Core process and security

| ID | Requirement | Source | Implementation | Tests | Status |
|---|---|---|---|---|---|
| SYS-1 | Single Core process per data directory | Handoff §26 | `platform.AcquireLock`, `core.Open` | `TestLockExclusive`, `TestInitReopenAndLock`, `TestSmokeBinary` | Done |
| SYS-2 | Owner-only data directory | SECURITY §3 | `EnsurePrivateDir` (protected DACL / 0700) | `TestEnsurePrivateDir` | Done |
| SYS-3 | Data directory bound to the owning OS user | SECURITY §3 | `core.verifyIdentity` | `TestInitReopenAndLock` | Partial (no negative cross-user test possible on a single-user host) |
| SYS-4 | Strict, bounded configuration | Handoff §25.6 | `internal/config` | `TestRejections`, `TestOverrides` | Done |
| SYS-5 | Log redaction of params/content/secrets | API §22, SECURITY §6 | `internal/logging` | `TestRedaction`, `TestSensitiveKey` | Done |
| SYS-6 | Errors never expose internal causes | API §19 | `errs.E.Message` vs cause; CLI `fail`; `protocol.ErrorFrom` | `TestCLILifecycle`, `TestErrorFromNeverLeaks`, `TestHandlerFailureModes` | Done |
| SYS-7 | Crash safety: DB valid after an unclean stop | DB §6 | WAL + FULL sync | `TestSmokeBinary`, `TestCrashDuringWrites` | Done |
| SYS-8 | Layered dependency direction; no network listeners | ARCHITECTURE §4 | `internal/archtest` | `TestDependencyDirection`, `TestNoNetworkListeners` | Done |
| SYS-9 | RFC 8785 canonical JSON; strict decoding (dup keys, depth 64) | API §4, RPS §5 | `internal/canonjson` | canonjson tests (RFC example) | Done |
| SYS-10 | UUIDv7 identifiers | DB §2.1 | `internal/ids` | ids tests | Done |

Rows for API, packages, matching, agent and Dashboard requirements are added
as each phase begins. Handoff §25-37 acceptance criteria map 1:1 to new rows.
