# Synlibra Core
## Product, Architecture and Technical Specification

**Document type:** Authoritative implementation specification  
**Version:** 2.0  
**Status:** Implementation baseline  
**License:** MIT  
**Product:** Synlibra  
**Supersedes:** Previous Core Product/Architecture and Core Technical specifications

---

# 1. Purpose and scope

Synlibra is a local-first, universal shared-resource engine for AI agents and other compatible applications.

Its purpose is to provide a common, persistent, searchable, permission-controlled resource system that multiple agents can use without duplicating their resource stores or relying on each agent's context window as the permanent storage location.

Synlibra reduces repeated context injection, improves consistency between agents, provides deterministic retrieval for mandatory rules, and gives users control over resources shared across their agent applications.

Synlibra Core is the authoritative local engine. It is not an AI agent, model, prompt manager, or centralized organizational dashboard.

## 1.1 Core responsibilities

Core owns:

- Resource registration, storage, revisioning, and retrieval.
- Standing rules and deterministic rule evaluation.
- Facts and structured reference information.
- Skills, tools, workflows, templates, documents, and other resource types.
- Resource ownership, permissions, lifecycle, and trust metadata.
- Dependency resolution and compatibility validation.
- Local resource indexing and retrieval.
- Local audit history.
- Organizational policy enforcement using verified policy state received from Dashboard.
- Local integration interfaces used by agent adapters.
- Import, export, backup, restore, migration, and integrity verification.

## 1.2 Explicit exclusions

Core does not:

- Implement agent-specific hooks or plugins internally.
- Replace the AI agent's own reasoning or execution engine.
- Guarantee enforcement capabilities the agent host does not expose.
- Operate an organizational web dashboard.
- Administer subscriptions, billing, or seats.
- Centrally manage users or machines.
- Require an internet connection for ordinary local operation.
- Send resource contents, prompts, conversations, or local files to Dashboard by default.
- Depend on remote AI, embeddings, or semantic search for mandatory rule retrieval.

These responsibilities belong to the relevant agent integration or Dashboard component.

# 2. Architectural principles

1. **Local-first:** Core must work independently of Dashboard and network connectivity.
2. **One authoritative local registry:** All connected agents on a machine use the same Core resource registry.
3. **Deterministic mandatory retrieval:** Mandatory rules must never depend on probabilistic retrieval.
4. **Trust is explicit:** A resource's existence or successful import does not establish that it is trusted.
5. **Ownership and permissions are separate:** Ownership does not automatically grant unlimited access.
6. **Immutable history:** Revisions and audit records preserve meaningful history.
7. **Fail safely:** Failure of mandatory policy verification or enforcement must not silently permit prohibited execution.
8. **Minimal context consumption:** Retrieve only applicable resources, while preserving mandatory content.
9. **Extensible resource types:** New types must not require redesigning the registry.
10. **No unnecessary cloud dependency:** Remote services may extend functionality but cannot become a hidden requirement for local operation.

# 3. High-level architecture

Core consists of the following logical modules:

- **Registry:** authoritative metadata, resource identities, revisions, ownership, permissions, and lifecycle.
- **Content Store:** resource content and binary assets.
- **Retrieval Engine:** deterministic matching, filtering, ranking where appropriate, and dependency inclusion.
- **Rule Engine:** mandatory rule selection, authority evaluation, and conflict detection.
- **Dependency Manager:** dependency validation, compatibility, and activation order.
- **Permission Engine:** authorization for resource operations.
- **Package Manager:** import, export, validation, and package integrity.
- **Audit Engine:** append-only local event history.
- **Policy Client:** receives and verifies organizational policy bundles.
- **Local IPC Service:** exposes authenticated operations to agent integrations.
- **Maintenance Manager:** migrations, integrity checks, backups, restore, and recovery.

Modules may be implemented in one process initially. Their interfaces must remain logically separated so they can be independently tested and later separated if necessary.

# 4. Storage architecture

## 4.1 Authoritative database

Use SQLite as the authoritative metadata and state database.

Requirements:

- Enable foreign-key enforcement on every connection.
- Use WAL mode for normal operation.
- Configure a bounded busy timeout.
- Use explicit transactions for multi-record state changes.
- Use parameterized SQL exclusively.
- Use schema versioning and ordered migrations.
- Prevent concurrent migrations.
- Never expose arbitrary SQL to agent integrations.
- Run integrity checks during maintenance and recovery.
- Use SQLite's supported consistent backup mechanism rather than copying an active database file without coordination.

The database is the source of truth for resource metadata, revision relationships, ownership, permissions, lifecycle, dependency declarations, and local policy state.

## 4.2 Content storage

Small text resources may be stored directly in SQLite.

Large resources and binary assets should use a managed content-addressed file store.

Requirements:

- Each stored object receives a cryptographic content hash.
- Files are written to temporary locations and atomically moved into their final location.
- The database must not reference a content object until its write is complete and verified.
- Existing identical content may be deduplicated.
- A content object must not be physically removed while referenced by an active revision, retained revision, legal preservation requirement, or pending transaction.
- Garbage collection must first establish that no valid reference exists.
- Missing or corrupt content must produce an explicit integrity error, never an empty substitute.

Use SHA-256 for content identity and integrity verification. Package authenticity and organizational policy authenticity require digital signatures in addition to hashes.

## 4.3 Database transaction boundaries

Operations that change resource state must be atomic from the perspective of other Core clients.

For example, activating a revision must not expose a partially updated resource, missing dependency, or incomplete permission state.

Use optimistic concurrency for resource edits. A write must specify the revision or version it expects to modify. If the current revision differs, reject the write with a conflict response. Do not silently overwrite another agent's changes.

# 5. Identity model

Use UUIDv7 identifiers for newly created entities where chronological ordering is useful.

At minimum, distinguish:

- Resource ID: stable identity of a resource.
- Revision ID: immutable identity of one resource revision.
- Package ID: identity of an exported/imported package.
- Dependency ID: identity of a declared dependency relationship.
- Principal ID: user, group, service, agent, or system principal.
- Machine ID: stable local machine enrollment identity.
- Agent instance ID: identity of a registered agent installation.
- Policy bundle ID: identity of a received organizational policy bundle.
- Audit event ID: unique immutable event identity.
- Transaction/correlation ID: links related operations and diagnostics.

Resource identity survives ordinary updates. Each meaningful update creates a new immutable revision.

A copy creates a new resource identity and new ownership. Optional lineage metadata may point to the source resource, but trust, permissions, and organizational authority must not transfer automatically.

Imports must detect identity collisions and require an explicit resolution strategy. They must never silently replace an existing resource merely because its display name matches.

# 6. Resource model

## 6.1 Supported resource categories

The initial extensible resource type system must support:

- Standing rules.
- Facts and structured reference data.
- Skills and instructions.
- Tools and tool definitions.
- MCP server definitions.
- Workflows and procedures.
- Collections.
- Documents and reference material.
- Templates.
- Configuration resources.
- Other registered resource types through a versioned extension mechanism.

Resource type defines structure and handling, not trust or authority.

## 6.2 Common resource metadata

Every resource must support:

- Stable ID.
- Type and type-schema version.
- Name and description.
- Owner and creator.
- Creation and modification timestamps.
- Current revision reference.
- Lifecycle state.
- Trust and validation state.
- Scope.
- Tags and matching metadata.
- Dependency declarations.
- Access-control metadata.
- Provenance and optional lineage.
- Content hash.
- Compatibility declarations.
- Revision history.

Type-specific metadata must be validated against that resource type's schema.

## 6.3 Resource lifecycle

The lifecycle must support:

- Draft.
- Pending validation.
- Active.
- Inactive.
- Archived.
- Quarantined.
- Deprecated.
- Deleted/tombstoned.

State transitions must be validated. An invalid transition is rejected and audited.

Quarantine prevents execution or retrieval for operational use while preserving content, metadata, and evidence for investigation.

Deletion is initially logical. Physical removal is a separate garbage-collection operation subject to retention, dependency, and preservation requirements.

Rollback creates a new revision based on an earlier revision. It does not erase or rewrite revision history.

# 7. Revisioning and compatibility

Use two distinct concepts:

1. **Resource revision:** immutable record of an actual change.
2. **Compatibility version:** version exposed to packages and dependency declarations.

Use Semantic Versioning for resource compatibility where a resource type supports it.

- Major: breaking compatibility.
- Minor: backward-compatible capability or schema additions.
- Patch: backward-compatible corrections.

The internal revision sequence is independent of SemVer. A patch-level update may create several internal revisions.

Each revision must record:

- Parent revision.
- Author/principal.
- Timestamp.
- Change summary.
- Content hash.
- Validation result.
- Compatibility version.
- Dependency snapshot.
- Relevant provenance.

Concurrent edits use compare-and-swap semantics. Conflicts return the current revision identifier and do not discard either party's work.

# 8. Resource trust and validation

Trust must be separate from lifecycle and ownership.

A resource can be active but not trusted for a sensitive execution purpose. A resource can be trusted in one scope but not another.

Validation checks include:

- Schema validity.
- Content integrity.
- Package authenticity where applicable.
- Dependency compatibility.
- Permission compatibility.
- Required metadata.
- Type-specific safety checks.
- Organizational restrictions.
- Conflicts with higher-authority resources.

Validation does not automatically grant trust.

Imported resources begin in a non-executable, untrusted state unless an explicit trusted import policy establishes otherwise.

Organizational resources must carry verifiable organizational provenance. A local resource cannot claim organizational ownership by setting a metadata field.

# 9. Standing rules and deterministic retrieval

## 9.1 Two-tier retrieval model

Core supports:

**Tier 1 — Mandatory rules**

A small, explicitly designated set of rules that must be available for every applicable request. These are loaded deterministically, not discovered by semantic or keyword search.

**Tier 2 — Conditional rules**

Rules selected for a request based on deterministic matching conditions, scope, and authority.

The exact Tier-1 set is determined by applicable policy and scope. Core must not silently trim mandatory rules to fit a context budget.

If mandatory material cannot be supplied within the integration's declared budget, Core returns an explicit capacity failure and the integration must not pretend that the request is fully compliant.

## 9.2 Matching language

Use a versioned, typed matching schema rather than arbitrary executable expressions.

Supported initial conditions should include:

- Task domain.
- Resource type.
- Explicit tags.
- Output type.
- Agent or agent capability.
- Project or workspace scope.
- User and group scope.
- Machine scope.
- Explicit request attributes supplied by the integration.

Matching must be deterministic and bounded. It must not execute resource-provided code.

A missing or unknown condition must not be interpreted as a successful match.

The matching schema must be versioned so that future changes do not silently alter existing rule meaning.

## 9.3 Rule authority

Authority is determined by trusted provenance and scope, not by a priority label supplied by the resource author.

At minimum, the authority order is:

1. Platform-enforced security and integrity constraints.
2. Verified mandatory organizational policy within its declared scope.
3. Authorized local user rules.
4. Ordinary imported or third-party resources.
5. Untrusted or unverified content.

A lower-authority rule cannot cancel, weaken, or bypass a higher-authority requirement.

Within the same authority level, use explicit scope specificity and declared precedence. If two equally authoritative mandatory rules remain genuinely contradictory, return a conflict requiring resolution. Do not guess which rule to ignore.

Priority labels may assist presentation or ordering but cannot independently elevate authority.

## 9.4 Retrieval explanations

Retrieval responses should include:

- Selected resource and revision IDs.
- Match reason.
- Applicable scope.
- Authority level.
- Dependency inclusions.
- Exclusions where useful.
- Any unresolved conflict.
- Whether the result is complete.

This information supports debugging without requiring the agent to inspect Core's database.

# 10. Facts and structured information

Facts are distinct from behavioral rules.

Facts may be represented as:

- Typed key/value records.
- Structured JSON values validated against a schema.
- Human-readable reference text.
- Versioned external references.

Facts must include provenance, scope, timestamps, and optional expiration or review metadata.

Core must not automatically convert retrieved facts into behavioral rules.

Conflicting facts should be reported with their source and scope. Core must not silently choose the newest value when the competing values have different authority or applicability.

# 11. Dependencies

Resources may declare required or optional dependencies.

A dependency declaration includes:

- Target resource identity or resolvable package identity.
- Required/optional status.
- Version constraint.
- Compatible resource types.
- Optional feature or capability requirement.

Resolution requirements:

- Resolve dependencies before activation.
- Validate the complete dependency graph.
- Reject missing or incompatible required dependencies.
- Detect prohibited cycles.
- Use topological activation ordering.
- Pin exact versions by default for reproducible execution.
- Allow explicitly declared compatible ranges where appropriate.
- Record the resolved dependency snapshot in the revision or activation record.

Optional missing dependencies must be reported but need not prevent activation.

A dependency update must not silently change the behavior of an already activated resource. It requires a new validated activation state.

# 12. Collections

Collections group resources and may be static or dynamic.

Static collections record explicit membership.

Dynamic collections use a versioned, deterministic query definition. They must not run arbitrary code or depend on an external semantic model.

Nested collections are permitted, but cycles are prohibited.

Every collection revision must preserve a membership snapshot or enough deterministic information to reproduce the membership at that revision.

Permissions on a collection do not automatically override permissions on its members.

# 13. Permissions and ownership

Core uses explicit principals and scoped permissions.

Principal types include:

- Local user.
- Group.
- Agent instance.
- Machine.
- Organization.
- Core system service.

Permissions must be checked by Core for every protected operation. Agent integrations cannot grant themselves permissions by supplying claimed user or machine identities.

The initial permission vocabulary should cover:

- Read metadata.
- Read content.
- Query/retrieve.
- Create.
- Edit.
- Create revision.
- Activate/deactivate.
- Archive.
- Delete/tombstone.
- Manage permissions.
- Import/export.
- Manage dependencies.
- Manage trust/validation where authorized.

Authorization must consider principal, resource, operation, scope, ownership, and verified organizational restrictions.

Explicit denial and mandatory organizational restrictions cannot be overridden by a lower-level grant.

Permission changes are audited. Revocation must take effect for subsequent operations without relying on stale authorization caches.

Core must never expose a generic unrestricted database interface to an agent.

# 14. Organizational mode and policy enforcement

Organizational enrollment is explicit.

When enrolled, Core receives signed organizational policy bundles from Dashboard. Dashboard remains the authority for organizational policy issuance; Core remains the local enforcement authority.

## 14.1 Policy bundle requirements

Each bundle must contain:

- Organization identity.
- Target machine or applicable scope.
- Unique bundle identity.
- Monotonic policy sequence.
- Issued timestamp.
- Policy schema version.
- Minimum supported Core version.
- Policy content and hashes.
- Expiration/freshness metadata where applicable.
- Signing-key identifier.
- Digital signature.

Core verifies signature, organization identity, scope, schema compatibility, sequence, and policy integrity before activation.

An older policy sequence must never replace a newer accepted policy. Rollback requires an explicitly authorized recovery procedure.

Policy activation is atomic. A partially applied policy must never be presented as active.

## 14.2 Organizational resources

Organizationally owned resources are protected from unauthorized local modification or deletion.

Local users may create personal resources, subject to organizational restrictions. Local resources cannot override mandatory organizational rules.

A suspected bypass attempt or malicious contradictory resource is quarantined where it threatens organizational enforcement. Evidence is preserved and an appropriate audit/incident event is generated.

Ordinary harmless local additions should not be treated as security incidents.

## 14.3 Approved storage locations

In organizational mode, Core enforces approved resource and data locations supplied by policy.

Users cannot silently relocate managed resources to unapproved locations.

Outside organizational mode, users may select supported storage locations.

# 15. Offline behavior and freshness

Offline operation is a first-class requirement.

When Dashboard cannot be reached:

- Continue using the last successfully verified organizational policy.
- Do not accept unsigned or unverified policy updates.
- Do not lower policy sequence numbers.
- Queue eligible audit and synchronization events locally.
- Preserve local resources and permitted operations.
- Display policy freshness and synchronization health to authorized local users.
- Do not silently discard queued events.

Freshness rules are policy-controlled. Core must not invent a universal expiration period.

When a policy reaches a configured freshness boundary, Core follows the policy's defined behavior. If a mandatory restriction cannot be verified or its required state is no longer trustworthy, Core must block affected managed operations rather than silently proceed.

Core must distinguish:

- Dashboard unavailable.
- Policy stale but still permitted.
- Policy freshness exceeded.
- Policy signature invalid.
- Policy state corrupt.
- Local audit queue approaching capacity.
- Local audit evidence at risk of loss.

The last three conditions require explicit high-severity diagnostics and appropriate blocking behavior.

# 16. Local IPC and Core service

Core exposes a versioned local API to integrations.

Initial transport:

- Windows: authenticated named pipes.
- Linux/macOS: authenticated Unix domain sockets.

Do not expose an unauthenticated TCP listener by default.

Requirements:

- Authenticate the connecting process and principal.
- Bind the operation to an authorized user/machine/agent identity.
- Apply permission checks to every operation.
- Validate all request payloads.
- Enforce message-size and execution limits.
- Return structured responses and error codes.
- Support request correlation IDs.
- Avoid logging secrets or resource contents unnecessarily.
- Provide a health/readiness endpoint through the authenticated local interface.

The IPC protocol must be versioned independently of the internal database schema.

# 17. Core API contract

The initial logical API must expose these operation groups:

**Health and capabilities**
- Get Core health.
- Get Core version and API versions.
- Get supported resource types and capabilities.
- Get organizational enrollment and policy health.

**Retrieval**
- Query resources.
- Retrieve resource content by ID and revision.
- Retrieve applicable rules for a declared request context.
- Explain a retrieval result.

**Resource management**
- Create resource.
- Update resource using expected revision.
- Retrieve resource metadata and history.
- Change permitted lifecycle state.
- Manage dependencies.
- Manage collection membership.
- Import and export packages.

**Authorization**
- Check or evaluate a requested operation.
- Retrieve effective permissions for an authorized principal.
- Revoke or update local credentials where authorized.

**Maintenance**
- Run integrity check.
- Create backup.
- Restore backup through a controlled maintenance workflow.
- Report migration state.

**Policy**
- Receive a policy bundle.
- Verify and activate a bundle.
- Retrieve current verified policy metadata.
- Report policy and synchronization state.

Every API operation must define its input schema, output schema, authorization requirement, idempotency behavior, and error conditions in the implementation API reference.

No agent-facing API may return unrestricted SQL or internal secret material.

# 18. Error model

Use structured errors with:

- Stable machine-readable code.
- Human-readable message.
- Retryability indicator.
- Correlation ID.
- Relevant resource/revision identifiers where safe.
- Optional remediation guidance.

At minimum, distinguish:

- Invalid request.
- Unsupported API version.
- Unauthorized.
- Forbidden.
- Not found.
- Revision conflict.
- Dependency missing.
- Dependency incompatible.
- Resource quarantined.
- Resource inactive.
- Validation failed.
- Policy conflict.
- Policy signature invalid.
- Policy rollback rejected.
- Policy stale.
- Storage unavailable.
- Content integrity failure.
- Database unavailable.
- Capacity exceeded.
- Operation interrupted.
- Maintenance required.

Do not make integrations parse human-readable messages to determine behavior.

# 19. Caching and change propagation

Core may cache retrieval results and resource metadata.

Cache keys must include relevant resource revision, policy generation, scope, and authorization context.

Use a monotonic local change sequence to invalidate stale caches. Integrations may receive local change notifications, but notifications are an optimization, not the source of truth.

Every security-sensitive lookup must verify that the relevant policy and authorization generation is current.

Permission revocation and policy changes must not remain ineffective merely because an adapter retained a cached result.

# 20. Import, export, and package handling

Use a versioned package format defined by the Shared Resource Package Standard.

Packages must include:

- Package manifest.
- Package format version.
- Resource identities and revisions.
- Resource type and schema versions.
- Content hashes.
- Dependency declarations.
- Provenance and lineage metadata.
- Compatibility declarations.
- Optional signatures.
- Required assets.

Import process:

1. Parse without activation.
2. Validate package structure and size limits.
3. Verify hashes and signatures where present.
4. Validate schemas and compatibility.
5. Resolve dependencies.
6. Check identity collisions.
7. Apply authorization and organizational restrictions.
8. Present validation results.
9. Activate only through an authorized operation.

Untrusted imported resources must not execute during validation.

Export must preserve resource identity and revision information where appropriate, but importing into another owner or environment must not automatically transfer trust or permissions.

# 21. Audit and telemetry

Core maintains a local append-only audit ledger for meaningful state changes.

Audit events include:

- Event ID and timestamp.
- Principal and agent/machine identity.
- Operation and target.
- Before/after revision or state references.
- Result.
- Correlation ID.
- Relevant policy generation.
- Integrity metadata.

Audit records must not contain secrets, full prompts, or unnecessary resource content.

Local audit evidence is authoritative for local operations. When enrolled, eligible events are queued for Dashboard synchronization.

Query telemetry is optional and governed by explicit configuration and organizational policy. It must not become a prerequisite for retrieval.

Default standalone behavior must make no network calls.

# 22. Security requirements

Core must defend against:

- Malicious imported resources.
- Forged organizational policies.
- Resource identity spoofing.
- Unauthorized local IPC clients.
- Permission escalation.
- Dependency substitution.
- Revision rollback.
- Database tampering.
- Content-store corruption.
- Stale authorization caches.
- Secret leakage through logs or exports.
- Malicious or compromised agent integrations.

Use established cryptographic libraries and operating-system secret stores. Do not invent cryptographic algorithms or store plaintext credentials in ordinary configuration files.

Use platform-protected secret storage for local credentials and encryption keys.

Core must validate resource content as data. Resource content must never be treated as executable instructions to Core itself.

# 23. Backup, restore, and recovery

A valid backup must include:

- Consistent SQLite database snapshot.
- Referenced content blobs.
- Content hashes and manifest.
- Relevant configuration.
- Required encryption/key metadata, without exposing secret key material.
- Policy metadata necessary to identify the last verified organizational state.
- Audit data.

Backups must be verifiable.

Restore must:

1. Enter controlled maintenance mode.
2. Validate the backup manifest and integrity.
3. Restore database and content as a consistent set.
4. Verify all referenced content.
5. Run database integrity checks.
6. Reconcile policy and sequence state safely.
7. Rebuild derived indexes/caches.
8. Record the recovery operation.
9. Resume service only when mandatory integrity checks pass.

Restoring an old backup must not permit organizational policy rollback. Core must reconcile its restored policy sequence with any available trusted monotonic state and require a controlled recovery process if it cannot establish safe ordering.

Provide documented export and recovery options that do not require Dashboard availability for ordinary standalone users.

# 24. Installation, upgrades, and migrations

Core installation must be independent of any specific agent.

Upgrades must:

- Validate platform and version compatibility.
- Back up state before destructive schema changes.
- Run ordered, transactional migrations where possible.
- Preserve resource identity, revisions, permissions, and audit history.
- Validate content-store consistency.
- Report migration failures clearly.
- Never silently downgrade or discard newer data.

A failed migration must leave Core in a recoverable state. Do not resume normal operation against a partially migrated schema.

Core upgrades should not automatically update agent integrations unless the installation mechanism explicitly supports and validates that operation.

# 25. Performance and resource limits

Performance targets must be established using representative fixtures and repeatable benchmarks rather than arbitrary claims.

Measure:

- Startup and readiness time.
- Retrieval latency by database size.
- Rule matching latency.
- Concurrent agent reads and writes.
- Import/export throughput.
- Backup and restore duration.
- Memory and storage use.
- Large resource handling.
- Cache invalidation behavior.

The design must support hundreds to thousands of resources without requiring semantic search.

FTS5 or other indexing improvements may be introduced when benchmarks justify them. Deterministic fallback behavior must remain available where optional SQLite capabilities are absent.

No performance optimization may silently reduce mandatory-rule recall or weaken authorization checks.

# 26. Testing and acceptance criteria

Core is not implementation-complete until automated tests demonstrate:

**Storage and identity**
- Database initialization and migrations.
- Transaction interruption recovery.
- Revision identity and concurrency conflict handling.
- Content hash validation.
- Database/content-store consistency.

**Resources**
- All initial resource types.
- Lifecycle transitions.
- Import validation.
- Trust separation.
- Quarantine.
- Dependency resolution and cycle detection.
- Collection behavior.

**Rules**
- Deterministic Tier-1 retrieval.
- Tier-2 matching.
- Scope and authority precedence.
- Mandatory rule conflict detection.
- No silent trimming.
- Matching reproducibility.

**Permissions**
- User, group, machine, and agent authorization.
- Denial precedence.
- Organizational restrictions.
- Immediate revocation behavior.

**Organizational policy**
- Signature verification.
- Sequence and anti-rollback checks.
- Invalid policy rejection.
- Atomic activation.
- Offline operation.
- Staleness handling.
- Recovery from corrupted policy state.

**IPC**
- Authenticated local connections.
- Unauthorized process rejection.
- Version compatibility.
- Invalid payload handling.
- Concurrent agents.

**Recovery**
- Backup consistency.
- Restore validation.
- Missing/corrupt blob detection.
- Interrupted restore.
- Audit preservation.

**Performance**
- Repeatable benchmark suite.
- No mandatory retrieval regression.
- No authorization bypass through caching.

# 27. Implementation order

Recommended implementation phases:

1. Database, migrations, identity, and content store.
2. Resource registry, revisions, lifecycle, and validation.
3. Permission engine and local audit ledger.
4. Deterministic retrieval and rule engine.
5. Dependency manager and collections.
6. Package import/export and Shared Resource Package Standard integration.
7. Authenticated local IPC and public API.
8. Organizational policy verification and offline enforcement.
9. Backup, restore, and recovery.
10. Performance, security, compatibility, and conformance testing.

Each phase must pass its tests before the next phase depends on it.

# 28. Non-negotiable requirements

- SQLite is the authoritative local metadata store.
- Core works without Dashboard.
- Mandatory rules are retrieved deterministically.
- No silent dropping of mandatory requirements.
- No automatic trust of imported resources.
- Resource revisions and audit history are preserved.
- Organizational policy is signed and anti-rollback protected.
- Lower-authority resources cannot override mandatory organizational policy.
- Agent integrations cannot bypass Core authorization.
- Offline behavior is explicit and safe.
- No hidden network dependency in standalone mode.
- No custom cryptography.
- No arbitrary SQL interface for agents.
- No silent loss of audit or resource data.
- Core remains an MIT-licensed, independently usable product.

**End of specification.**