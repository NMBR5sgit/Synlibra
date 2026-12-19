# Requirements traceability matrix

Requirement → spec source → implementation → verifying tests. Status values:
**Done** (implemented + tested), **Partial**, **Planned** (phase).

## Product invariants

| ID | Requirement | Source | Implementation | Tests | Status |
|---|---|---|---|---|---|
| INV-1 | Exactly two tiers: Tier 1 always injected, Tier 2 searched/matched | MATCH §3.2, §8-9 | `resource_index.tier CHECK (1,2)`; retrieval in Phase 7 | Phase 7 | Partial |
| INV-2 | Tier 1 never silently trimmed | MATCH §8 | `applyBudget` (`incomplete` + warning) | `TestBudget`, `TestTier1Selection` | Done |
| INV-3 | Tier independent of type/category | Handoff, R-10 | `retrieval_json` per revision, separate `category` column | Phase 5 | Partial |
| INV-4 | Untrusted content cannot self-elevate to Tier 1 | R-10, AUTHZ trust | `BuildProfile`, trust rules in `Create`/`Update` | `TestProfileRules`, `TestAgentContentCannotSelfElevate` | Done |
| INV-5 | Context efficiency measured (tokens, latency, bytes) | Handoff §38+ | `internal/evaluation/bench_test.go`, `internal/rules/bench_test.go` (tokens approximated by presentation bytes) | `go test -bench .` | Done |
| INV-6 | No dependency on the Standing Rules Database | Instructions | `go.mod` has no such module | `internal/archtest` (imports) | Done |

## Storage (DB spec)

| ID | Requirement | Source | Implementation | Tests | Status |
|---|---|---|---|---|---|
| DB-1 | WAL, `synchronous=FULL`, FK on every connection, busy timeout | DB §3, §6 | `storage/db.go` `dsn`, `checkConnection` | `TestForeignKeysOnEveryConnection`, `TestBusyTimeoutAcrossProcesses` | Done |
| DB-2 | Never silently create a missing DB | DB §3 | `Options.Create` | `TestMissingDatabaseNotSilentlyCreated`, `TestInitReopenAndLock` | Done |
| DB-3 | Checksummed, transactional migrations; refuse newer schema | DB §7 | `storage/migrate.go` | `TestChecksumMismatchDetected`, `TestUnsupportedNewerSchema`, `TestMigrationUpgradeBacksUpAndFailureRollsBack`, `TestUpgradeV1ToV2AuthzTriggers`, `TestUpgradeV2ToV3Packages`, `TestUpgradeV3ToV5SyncTables` | Done |
| DB-4 | Verified backup before migration | DB §7, §12 | `backupBeforeMigration` (VACUUM INTO + integrity check) | `TestMigrationUpgradeBacksUpAndFailureRollsBack` | Done |
| DB-5 | Revisions immutable; resources tombstoned | DB §4.6-4.7 | triggers `trg_revisions_*`, `trg_resources_no_delete` | `TestResourceLifecycleAndRevisions` | Done |
| DB-6 | Current revision belongs to the same resource | DB §4.6 | composite FK `(id, current_revision_id)` | `TestResourceLifecycleAndRevisions` | Done |
| DB-7 | Active resource requires a revision | DB §4.6 | trigger `trg_resources_active_needs_revision` | `TestActiveRequiresRevision` | Done |
| DB-8 | Optimistic concurrency on revision updates | DB §6, API §16 | `SetCurrentRevision` with expected prev | `TestResourceLifecycleAndRevisions` | Done |
| DB-9 | Collection/membership cycles rejected | DB §4.3, §4.12 | recursive CTE triggers | `TestCollectionCycleAndDependencies`, `TestMembershipCycleAndSystemPrincipal` | Done |
| DB-10 | Missing dependencies reportable (no FK on target) | DB §4.11 | `resource_dependencies` | `TestCollectionCycleAndDependencies` | Done |
| DB-11 | Append-only, hash-chained audit; no secrets in details | DB §9, AUTHZ §14.3 | `storage/audit.go`, triggers | `TestAuditAppendOnlyAndChain`, `TestAuditRejectsSecrets`, `TestConcurrentAuditAppends` | Done |
| DB-12 | Change log only for committed transactions | DB §8 | `change_log` in the same tx | `TestFailedTxEmitsNoChange` | Done |
| DB-13 | Content-addressed blobs; temp → fsync → verify → rename; no overwrite of a corrupt blob | DB §10 | `storage/blobs` | `TestPutReadVerifyDedup`, `TestHashAndSizeMismatch`, `TestCorruptionDetectedAndNotOverwritten`, `TestConcurrentIdenticalPuts` | Done |
| DB-14 | Blob path never derived from caller names | DB §10, SECURITY | `RelPath` validates digest | `TestMissingAndInvalidDigest` | Done |
| DB-15 | Blob GC only for pending_delete and unreferenced | DB §10 | `DeleteBlobRecord` | `TestBlobRecordsAndGC` | Done |
| DB-16 | Blob/DB reconciliation: missing, corrupt, orphan, abandoned temp; explicit states + audit | DB §10 | `storage/integrity.go` `checkBlobs` | `TestIntegrityMissingCorruptOrphanTemp`, `TestIntegrityHealthy` | Done |
| DB-18 | Startup checks with named degraded/recovery state | DB §13 | `CheckIntegrity`, `core.Open` → `Instance.Health` | `TestIntegrityAuditAndPolicyProblems`, `TestIntegrityForeignKeyViolationReportedNotFatal` | Done |
| DB-19 | Consistent backup (DB snapshot + blobs) with verification | DB §12 | `core/backup.go`, CLI `backup`/`verify-backup` | `TestBackupRoundTripAndTamper`, `TestCLILifecycle` | Done |
| DB-20 | Restore through recovery validation | DB §12 | `Restore`, `stageRestore`, CLI `restore` | `TestRestoreRoundTrip`, `TestRestoreRollbackFlagged`, `TestRestoreRefusals`, `TestRestoreAuditAndTempSkip` | Done |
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
| API-10 | `system.health` distinguishes DB / blob / policy; no content in reasons; works in recovery | API §7.1 | `api.health`, `policyHealth` | `TestHealthAndCapabilities`, `TestHealthPolicyStates`, `TestRecoveryRequiredBlocksNonSystemMethods` | Done |
| API-11 | `system.capabilities` without secrets/config | API §7.2 | `api.capabilities` | `TestHealthAndCapabilities` | Done |
| API-12 | Timeouts (2 s health / 5 s retrieval / 10 s mutation), idle and per-frame timeouts | API §18 | `Method.Timeout`, `Limits` | `TestHandlerFailureModes`, `TestDisconnectAndTimeouts` | Done |
| API-13 | Response over limit → `CORE.API.MESSAGE_TOO_LARGE`; panics and plain errors → `CORE.SYSTEM.INTERNAL` with no leak | API §18-19 | `writeResponse`, `safeCall`, `ErrorFrom` | `TestHandlerFailureModes`, `TestErrorFromNeverLeaks` | Done |
| API-14 | Connection limit → retryable `CORE.API.BUSY` | API §18 | `Server.Serve` | `TestMaxConnectionsBusy` | Done |
| API-15 | Graceful shutdown: in-flight requests finish, idle connections close, endpoint removed | API §18, Handoff §26 | `Server.shutdown` | `TestShutdownDrainsInFlight` | Done |
| API-16 | Request logging: request/session/agent IDs, method, result code, duration; no params | API §22 | `handleFrame` | covered by logging redaction tests | Done |
| API-17 | Schemas under `schemas/api/1.0` kept in sync with code | API §6, CONTRACTS | `schemas/api/1.0/*` | `TestMethodSchemasMatchImplementation`, `TestErrorsSchemaMatchesRegistry` (golden) | Done |
| API-18 | Agent registration, capability levels, idempotency | API §5.2-5.4, §17 | `agentRegister`, `capabilityGrants`, `bindAgent` (identity checks and envelope agent-claim refusal done in Phase 4: AZ-6) | `TestAgentRegistrationAndBinding`, `TestBindAgentRefusals` | Done |

## Authorization (AUTHZ)

| ID | Requirement | Source | Implementation | Tests | Status |
|---|---|---|---|---|---|
| AZ-1 | Positive grants only; immutable except revocation; no deletion | AUTHZ §5.1, R-02 | `permission_grants` + triggers | `TestGrantsImmutableRevocableCascade` | Done |
| AZ-2 | Revoking an authority grant revokes derived grants | AUTHZ §15 | `RevokeDependentGrants` | `TestGrantsImmutableRevocableCascade` | Done |
| AZ-3 | Decision procedure (§11.2 order), permission registry (no wildcards, unknown rejected), fail-safe evaluation errors | AUTHZ §5.2-5.3, §11 | `authorization.Engine.Authorize`, `permissions.go` | `TestDefaultDenyAndOwnerBaseline`, `TestUnknownPermissionAndNoWildcards`, `TestRegistry`, `TestFailSafe` | Done |
| AZ-4 | System principal cannot be removed | AUTHZ §3 | trigger | `TestMembershipCycleAndSystemPrincipal` | Done |
| AZ-5 | Non-readable resources return NOT_FOUND; state never disclosed without a grant | R-08, AUTHZ §15.3 | `Engine.wireError`, lifecycle check after grants | `TestRequireWireErrors`, `TestLifecycleState`, `TestPermissionCheck` | Done |
| AZ-6 | Authentication: identity only from transport/session binding; spoofed, disabled, foreign-machine, unregistered/revoked agent rejected | AUTHZ §4, §17.1, API §5.4 | `Engine.evaluate` steps 1-3, `Session.Subject`, dispatch agent check | `TestAuthentication`, `TestAgentInstanceClaimRefused` | Done |
| AZ-7 | Scope evaluation from authenticated context (resource/user/agent/machine/team/organization/global) | AUTHZ §6 | `scopeApplies`, `contextMatches`, `resourceScope` | `TestScopes`, `TestOrganizationalAuthority` | Done |
| AZ-8 | Authority order: org-owned resources need org/system grants; mandatory restrictions and equal-authority conflicts | AUTHZ §7 | `findGrant`, `Restrictions` hook (policy engine in Phase 10) | `TestOrganizationalAuthority`, `TestMandatoryRestrictions` | Done (hook; policy content Phase 10) |
| AZ-9 | Agent capability independently constrains operations | AUTHZ §8 | step 9, `RequiredCapability` | `TestCapability` | Done |
| AZ-10 | Delegation bounded by grantor authority, scope, duration; no self/protected/global/org delegation; chain validity | AUTHZ §9 | `Engine.Grant`, `chainValid` | `TestDelegation`, `TestDelegationChainValidation` | Done |
| AZ-11 | Revocation/expiry take effect for the next operation; authorization generation advanced by DB triggers | AUTHZ §12, §13.3 | migration 0002, `Engine.Revoke`, `expired` | `TestExpiredAndRevokedGrants`, `TestConcurrentRevocation` | Done |
| AZ-12 | Decision cache keyed by generations, bounded by grant-chain expiry; sensitive/protected never cached; no counter = no cache | AUTHZ §13 | `cache.go` | `TestCacheInvalidation`, `TestSensitiveNeverCachedAndCreationInvalidates`, `TestFailSafe` | Done |
| AZ-13 | Audit: grant/revoke audited in-transaction (failure aborts); denials audited asynchronously; no secrets; spoofed IDs recorded as claims | AUTHZ §14 | `AuditEvent`, `core.denialAuditor` | `TestAuditRecords`, `TestAuditFailurePreventsGrant`, `TestOwnerAuthorityAndDenialAudit` | Done |
| AZ-14 | Every API method declares Public or SelfAuthorized; no engine = protected methods denied | AUTHZ §21, acceptance 1/15 | `Server.Register`, `dispatch` | `TestRegisterRequiresAuthorizationMode`, `TestProtectedMethodWithoutEngineDenied` | Done |
| AZ-15 | `permission.check` (informational; other principals need `principal.view`) | API §10.1 | `api/permission.go`, schema | `TestPermissionCheck`, `TestMethodSchemasMatchImplementation` | Done |
| AZ-16 | Owner baseline authority (system-sourced global grants, never re-created after revocation) | R-11 | `EnsureOwnerAuthority` | `TestDefaultDenyAndOwnerBaseline`, `TestOwnerAuthorityAndDenialAudit` | Done |

## Resources (Phase 5)

| ID | Requirement | Source | Implementation | Tests | Status |
|---|---|---|---|---|---|
| RS-1 | Closed RPS 1.0.0 envelope; Core-managed identity fields cannot be supplied; canonical storage and content hash | RPS 4-5, 16, 17.1, R-15 | `resources.Validator`, `Render`, `writeRevision` | `TestEnvelopeRejections`, `TestCreateGetUpdateRevisions` | Done |
| RS-2 | Ten registered types with payload validation; handlers validate and never execute | RPS 6-7 | `payloads.go`, `configschema.go` | `TestEveryRegisteredTypeHasAValidSample`, `TestPayloadRejections` | Done |
| RS-3 | Validator shapes equal the checked-in schemas | RPS 17, CONTRACTS | `Shapes`, `schemas/resource/1.0.0/*` | `TestShapesMatchSchemas` | Done |
| RS-4 | Immutable revisions; update by compare-and-swap; conflicts name the current revision; history readable | API 9.2, 9.4, ARCH 7 | `Service.Update`, `GetRevision` | `TestCreateGetUpdateRevisions`, `TestResourceMethodsEndToEnd` | Done |
| RS-5 | Lifecycle transition table; each transition needs its own permission; invalid transitions rejected and audited | ARCH 6.3, API 9.3, R-15 | `lifecycle.go`, `Service.SetState`, `AuditRejected` | `TestTransitionTable`, `TestLifecycleTransitions`, `TestSensitiveTransitionsNeedTheirOwnPermission` | Done |
| RS-6 | Content cannot raise its own tier; agent content is untrusted | R-10, R-15 | `BuildProfile`, trust rules in `Create`/`Update` | `TestProfileRules`, `TestAgentContentCannotSelfElevate` | Done |
| RS-7 | Dependencies: local resolution only; required deps resolve before activation; publisher/pin/version checks; cycles rejected | RPS 8, API 9.5, MATCH 7.4 | `resolve`, `checkActivation`, `detectCycle` | `TestDependencies`, `TestStaticCollectionActivation` | Done |
| RS-8 | Attachments only reference available managed blobs; content-addressed paths | RPS 9 | `attachments`, `writeRevision` | `TestDependencyAndAttachmentRejections`, `TestDependencies` | Done (upload transfer API in Phase 8) |
| RS-9 | List filtered by authorization, bounded, with tamper-proof, filter-bound continuation tokens | API 8.2, R-15 | `Service.List`, `seal`/`open` | `TestListPaginationAndFiltering`, `TestResourceMethodsEndToEnd` | Done |
| RS-10 | Idempotent mutations: same-transaction record, replay returns the original outcome, changed params conflict | API 17 | `Server.mutate`, `storage/idempotency.go` | `TestIdempotencyRecords`, `TestResourceMethodsEndToEnd` | Done |
| RS-11 | `synlibra.match` static validation and limits; SemVer 2.0.0 and constraints | MATCH 4-5, R-15 | `internal/rules`, `internal/semver` | `rules_test.go`, `semver_test.go` | Done (evaluation in Phase 7) |

## Packages and transfers (Phase 6)

| ID | Requirement | Spec | Implementation | Tests | Status |
|---|---|---|---|---|---|
| PK-1 | Archive inspection: RPS 3.3 path rules (NFC, case-fold collisions, traversal, absolute, symlinks, encryption, compression) and limits enforced while streaming | RPS 3, 12 phase 1, R-16 | `packages.Inspect`, `CheckPath`, `readLimited` | `TestArchivePathRules`, `TestZipBombAndLimits` | Done |
| PK-2 | Strict closed manifest, format/compatibility checks, digest over JCS without `manifest_digest`, complete inventory and file integrity | RPS 10, 17.2 | `ParseManifest`, `Digest`, `CheckInventory` | `TestValidUnsignedPackage`, `TestTamperedPackagesAreRejected`, `TestSchemasMatchValidator` | Done |
| PK-3 | Packaged documents validated like authored ones; identity matches inventory; attachments resolve to inventoried files; internal cycles rejected | RPS 12 phases 2-3, R-16 | `Validator.ParsePackaged`, `Service.inspect`, `topoOrder` | `TestPackagedDocumentChecks` | Done |
| PK-4 | Ed25519 signatures; outcomes unsigned / unknown_key / valid_untrusted / trusted / invalid / revoked / expired; trust from anchors only, publisher- and org-bound | RPS 10.4, 11, R-16 | `ParseEnvelope`, `EvaluateTrust`, `Signer` | `TestSignedPackages` | Done |
| PK-5 | Agents cannot establish trust or sign; anchors and signing key only via person-only CLI | RPS 11.1, API 16.3, R-16 | `cmd/synlibra-core/trust.go`, `AddLocalAnchor`, `RevokeLocalAnchor`, `CreateSigner` | `TestTrustAndSigningKeyCommands`, `TestSignedPackages` | Done |
| PK-6 | Two-step import: validate without changes; re-validate at commit; bound to principal+agent; expires; single use; exact expected changes | API 16.1-16.2, RPS 4.4, R-16 | `Service.Validate`, `Prepare`, `Commit` | `TestInstallUpdate`, `TestImportAuthorization`, `TestPackageMethodsEndToEnd` | Done |
| PK-7 | `copy` remaps identities and internal references; external references preserved; no permission inheritance; untrusted unless signed by a trusted key | RPS 4.4, 13, R-16 | `resources.Remap`, `Service.Commit`, `resources.Service.Import` | `TestExportAndCopyIntoAnotherInstallation`, `TestExternalDependencyPreserved`, `TestImportAuthorization` | Done |
| PK-8 | Atomic import: failure leaves no partial resources; failed activation keeps the prior revision | RPS 12 phase 6, 13 | `Service.Commit` (one transaction), `CheckActivation` | `TestFailedImportLeavesNoPartialResources`, `TestFailedActivationPreservesPriorRevision`, `TestExternalDependencyPreserved` | Done |
| PK-9 | Provenance of every imported revision (original IDs, package, digest, signature result, trust decision, importer) | RPS 13, R-16 | `resource_provenance`, `InsertProvenance` | `TestExportAndCopyIntoAnotherInstallation`, `TestUpgradeV2ToV3Packages` | Done |
| PK-10 | Export authorizes every resource and dependency, includes required dependencies and attachments, is deterministic and self-validated | RPS 14, API 16.3, R-16 | `Service.Export`, `collect`, `verifyExport`, `WriteArchive` | `TestExportAndCopyIntoAnotherInstallation`, `TestExportRequiresAccessAndAttachments`, `TestValidUnsignedPackage` | Done |
| PK-11 | Content transfer: chunk geometry, idempotent duplicates, ownership, digest and type at finish, cancellation, expiry, lost storage | API 13, R-16 | `internal/transfers`, `content.*` methods | `transfers_test.go`, `TestPackageMethodsEndToEnd` | Done |

## Matching and rule evaluation (Phase 7)

| ID | Requirement | Spec | Implementation | Tests | Status |
|---|---|---|---|---|---|
| EV-1 | Three-valued logic, null/missing/empty semantics, normalization, no partial evaluation of invalid documents | MATCH 5-6, 21.1, R-17 | `rules.Evaluate` | `TestFieldOperators`, `TestThreeValuedLogic`, `TestInvalidDefinitionNeverPartiallyEvaluated` | Done |
| EV-2 | Context: verified fields from Core only, unknown fields rejected, limits, standalone/direct-caller values | MATCH 4, 21.2, R-17 | `rules.BuildContext`, `Engine.evaluate` stage 3 | `TestBuildContext`, `TestContextRequestRejections` | Done |
| EV-3 | Status severity, retrieval statuses and decisions; only allow is permissive | MATCH 15, R-06, R-17 | `rules/result.go` | `TestStatusMappings` | Done |
| EV-4 | Tier 1: every applicable rule, never ranked or filtered; declared unknown-context behavior | MATCH 6.4, 8, 21.3 | `selectMandatory` | `TestTier1Selection`, `TestTier1UnknownBehaviors` | Done |
| EV-5 | Tier 2: matching, triggers, explicit IDs, exclusions, type filter, result limit, deterministic order | MATCH 9, R-05, R-17 | `selectConditional`, `sortConditional` | `TestTier2SelectionAndOrder` | Done |
| EV-6 | Authorization filters candidates silently; unreadable and absent IDs indistinguishable; no discovery permission is an error | MATCH 7.3, 20 | `Engine.evaluate` stages 1-4 | `TestAuthorizationFiltersCandidates` | Done |
| EV-7 | Dependencies: transitive, authorized, bounded, required vs optional, Tier 1 always delivered | MATCH 11, R-17 | `walker`, `resolveDependencies` | `TestDependencies`, `TestDependencyLimits` | Done |
| EV-8 | Integrity, lifecycle and validity re-checked on every evaluation | MATCH 7.4-7.6, 16.4 | `Engine.load`, `withinValidity` | `TestIntegrityFailure`, `TestValidityAndLifecycle` | Done |
| EV-9 | Authority from trust; declared conflicts resolved by authority, equal authority unresolved; supersession validity; untrusted is information only | MATCH 10, R-17 | `applyConflicts`, `resolveConflict`, `presentation` | `TestConflictsAndSupersession`, `TestMandatoryConflictTier1` | Done |
| EV-10 | Budget: mandatory never truncated, explicit overflow with capacity, optional remainder in order | MATCH 13 | `applyBudget` | `TestBudget` | Done |
| EV-11 | Acknowledgments: human-only, verified-only, revision-bound, expiry, exceptions, enforcement limitation reported | MATCH 12 | `EvaluateAcknowledgment`, `evaluateRequirements`, `storage.InsertAcknowledgment` | `TestAcknowledgments` | Done |
| EV-12 | One snapshot, no cache, fresh state for every agent, deterministic results, non-complete outcomes audited without context values | MATCH 16, 19 | `Engine.Evaluate`, `record` | `TestFreshnessDeterminismAudit` | Done |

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

## Phase 8: API

| ID | Requirement | Source | Implementation | Tests | Status |
|---|---|---|---|---|---|
| AP-1 | Retrieval and rule evaluation reachable over the API with verified context only | API 8.3, 8.4, R-18 | `resource.retrieve`, `resource.evaluate_rules` | `TestRetrieveAndEvaluateEndToEnd` | Done |
| AP-2 | Changes: redaction of unreadable resources, paging, full_refresh | API 14 | `changesSince` | `TestChangesAndAudit`, `TestGovernanceMethodsEnforceAuthorizationAndScope` | Done |
| AP-3 | Audit read scoped to the person and their agents before any record is read | API 15 | `auditEvents` | `TestGovernanceMethodsEnforceAuthorizationAndScope` | Done |
| AP-4 | Acknowledgments verified only by a host-established action; claims never self-verify | API 11 | `ackSubmit` | `TestAcknowledgmentEndToEnd`, `TestAgentAcknowledgmentVerification` | Done |
| AP-5 | Unknown policy never reads as "no restrictions" | API 12 | `policyRequirements` | `TestPolicyAndMaintenance` | Done |
| AP-6 | Blob GC: grace, mark-then-sweep, referenced content never removed | R-16, R-18 | `DB.CollectBlobs` | `TestCollectBlobs` | Done |
| AG-1 | Registration only by a person; requests never grant capability or level | API 5.2-5.3, R-19 | agentRegister, capabilityGrants | TestAgentRegistrationAndBinding | Done |
| AG-2 | Session binds only to an active instance of this machine and person; revocation immediate | API 5.4 | bindAgent, boundInstance | TestBindAgentRefusals, TestAgentRegistrationAndBinding | Done |
| PO-1 | Bundles verified: digest, tenant, trusted active signer, signature domain, scope, version, effective time | SYNC 12.5, R-20 | Manager.Verify | TestRejections, TestSigningKeyStatus, TestNotEnrolledAndOtherTenantAnchor | Done |
| PO-2 | Sequence cannot roll back; idempotent retransmission; refused bundle never occupies a slot | SYNC 12.3 | Manager.Verify, Apply | TestRejections, TestExactRetransmissionIsIdempotent | Done |
| PO-3 | Activation atomic with generation, freshness, machine sequence and audit | SYNC 12.7 | Manager.Apply | TestActivation, TestActivationIsAtomic | Done |
| PO-4 | Unknown or stale policy never looks unrestricted | SYNC 19.3, R-20 | Source, evaluateRequirements | TestRequirementSource, TestFreshnessSource, TestEnrolledPolicyDrivesEvaluation | Done |
| EN-1 | Invitation validated; https only; expiry; policy keys anchored; wrong tenant, refusal and other organization leave nothing behind | SYNC 6, R-21 | ParseInvite, Enroll | TestParseInvite, TestEnroll, TestEnrollFailures, TestEnrollAndSyncEndToEnd | Done |
| SY-1 | TLS 1.3, no redirects, untrusted certificate never receives the credential | SYNC 25, R-21 | NewClient, Client.do | TestTransportSecurity | Done |
| SY-2 | Policy cycle: activate, confirm, forged bundle reported, no rollback via the service | SYNC 12, R-21 | Syncer.cycle | TestPolicySync | Done |
| SY-3 | Audit upload: durable ack only, partial ack, idempotent retry, never past what was sent | SYNC 15, R-21 | uploadAudit | TestAuditUpload, TestAuditPartialAckKeepsRemainder, TestLostAcknowledgmentIsRetriedAsSameBatch, TestAuditAcknowledgmentIsNotTrustedBlindly | Done |
| SY-4 | Backoff with jitter; subscription states | SYNC 22, 23, R-21 | finish, NextBackoff | TestBackoff, TestSubscriptionStates, TestRevokedCredentialAndRetryAfterRejection | Done |
| OR-1 | Organization content always prevails over local content (hard-coded) | R-22, MATCH | `authorityRank`, `applyConflicts` | `TestOrganizationContentAlwaysPrevails`, `TestConflictsAndSupersession` | Done |
| OR-2 | Exclusions and type filters cannot remove organization content | R-22 | `excludedBy`, `selectConditional` | `TestCallerCannotRemoveOrganizationContent` | Done |
| OR-3 | Bundle mandates: Tier 1, pinned revision, declared digest, never skipped | SYNC 12.2, R-22 | `applyMandates`, `Source.OrgPolicy` | `TestOrganizationMandates`, `TestResourceSectionsAndOrgPolicy` | Done |
| OR-4 | Bundle restrictions withhold local content at every tier, never organization content | SYNC 12.2, R-22 | `applyRestrictions` | `TestOrganizationRestrictions`, `TestResourceSectionsAndOrgPolicy` | Done |
| CR-1 | Credential renewal requires machine-key possession; revoked is never retried | SYNC 10, R-23 | `renewIfDue`, `Renew` | `TestCredentialRenewal`, `TestRenewalRequiresTheMachineKey`, `TestRevokedCredentialIsNotRenewed` | Done |
| KR-1 | Key rotation with overlap, no lockout, no key reuse | SYNC 12.6, R-23 | `planTrustUpdates` | `TestKeyRotationWithOverlap`, `TestTrustUpdateRules` | Done |
| KR-2 | Recovery key changes trust only, never policy | SYNC 12.6, R-23 | `sameEnforceable` | `TestRecoveryKeyChangesTrustNeverPolicy`, `TestEnrollmentStoresRecoveryKeys` | Done |
| HR-1 | Machine health report: counters and codes only, advisory | SYNC 16, R-24 | `BuildHealth`, `ReportHealth` | `TestHealthReport`, `TestHealthReflectsFailuresAndQueue`, `TestHealthRefusalDoesNotStopSync`, `TestHealthEdgeStates` | Done |
| RS-1 | Verified restore: preserve, stage, validate, anti-rollback flag (DB A12, ARCH 23) | R-26 | `Restore`, `stageRestore`, `RecordProtectedSequence` | `TestRestoreRoundTrip`, `TestRestoreRollbackFlagged`, `TestRestoreRefusals`, `TestRestoreAuditAndTempSkip`, `TestRestoreAuditOnSuccess`, `TestProtectedSequence`, `TestStageBackupAsDataDir` | Done |
| RS-2 | Protected anti-rollback value committed with policy activation | DB A12, R-26 | `recordProtectedSequence`, `Manager.ProtectedDir` | `TestProtectedAntiRollbackCommitted` | Done |
| RV-1 | Recovery status report: state, reasons, counters only, advisory | R-26 | `BuildRecoveryReport`, `ReportRecovery` | `TestRecoveryReport`, `TestRecoveryRefusalDoesNotStopSync`, `TestRecoveryEdgeStates`, `TestRecoveryUnhealthyAndRemoteCode` | Done |
| TC-1 | resource.trust_change: person only, org-controlled refused, audited | R-26 | `TrustChange`, `resource.trust_change` | `TestResourceMethodsEndToEnd` | Done |
| PK-1 | Org vault packages fetched, digest-verified, installed as org content, deduped | R-25 §1-5 | `packageFetcher.FetchPackage`, `Client.FetchPackage`, `CommittedImportByPackageHash`, `RolePackage` | `TestOrgPackageInstallCycle`, `TestOrgPackageInstallRefusals`, `TestPackagePublisherKeys`, `TestFeaturesMatchCanonicalList` | Done |
| PK-2b | Package removal archives org resources only; relisting reinstates; personal resources never touched | R-25 6, R-27 4 | `packageFetcher.Reconcile`, `storage.OrgPackageResources` | `TestOrgPackageWithdrawal` | Done |
