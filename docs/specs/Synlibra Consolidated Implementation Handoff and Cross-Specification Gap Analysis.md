# Synlibra — Consolidated Implementation Handoff and Cross-Specification Gap Analysis

**Document type:** Master implementation handoff  
**Audience:** Autonomous AI coding agent  
**Purpose:** Reconcile the Synlibra specifications, establish implementation order, define cross-component requirements, and mandate continuous testing, regression testing, and autonomous progression.  
**Status:** Implementation handoff baseline

---

# Part I — Mission and governing rules

## 1. Mission

Implement Synlibra as a reliable, secure, local-first shared-resource engine for AI agents, together with its separately deployable Agent Integration and commercial Synlibra Dashboard components.

The implementation must follow the existing approved specifications. This document coordinates those specifications; it does not replace their detailed technical requirements.

The coding agent is expected to:
- Inspect the repository and all relevant specifications before implementation.
- Reconcile the actual specifications with this handoff.
- Identify genuine contradictions, missing interfaces, and implementation dependencies.
- Implement the system in the phases defined below.
- Test each phase independently.
- Fix defects and retest until the required tests pass.
- Regression-test completed phases as later phases are implemented.
- Test actual cross-component integration, not just isolated components.
- Continue autonomously through subsequent phases when their prerequisites are satisfied.

**The user is not responsible for managing the implementation sequence, combining instructions, deciding where requirements belong, or repeatedly authorizing routine development steps.**

## 2. Product boundaries

These products must remain distinct.

### 2.1 Synlibra Core

Synlibra is the MIT-licensed, end-user application and universal shared-resource engine.

It owns:
- Local resource storage and lifecycle.
- Resource discovery and retrieval.
- Matching and rule evaluation.
- Dependencies and resource relationships.
- Local authorization and enforcement.
- Local APIs and inter-process communication.
- Package import and export.
- Standalone operation.
- Organizational policy enforcement when enrolled.

Core must remain useful without Synlibra Dashboard.

### 2.2 Synlibra Agent Integration

Agent Integration connects individual agent applications to Synlibra Core.

It owns:
- Host-specific adapters.
- Agent lifecycle integration.
- Host-specific interception and acknowledgment mechanisms.
- Translation between host capabilities and the common Synlibra interface.
- Reporting what the host integration can actually verify.

It must not duplicate Core's resource registry, retrieval, authorization, matching, or rule-evaluation logic.

### 2.3 Synlibra Dashboard

Synlibra Dashboard is the separate commercial organizational administration and compliance platform.

It owns:
- Organizational identity and enrollment.
- Organization-wide policy administration.
- Administrative permissions and scope.
- Signed policy distribution.
- Central synchronization.
- Central compliance records and organizational reporting.
- Dashboard-specific subscription and administration functions.

Dashboard must not become a remote replacement for Core's local resource engine. It must not inspect arbitrary prompts, conversations, files, or secret stores.

### 2.4 Shared Resource Package Standard

The Shared Resource Package Standard defines the portable resource/package format used by Core and resource publishers.

It is a shared contract, not another resource engine.

## 3. Specification authority

Before changing code, inspect the actual repository and identify the authoritative versions of the existing specifications.

The known specification inventory includes:

1. Synlibra Core Specification.
2. Core Database Specification.
3. Core API Specification and wire protocol.
4. Core Authorization Specification.
5. Core Matching and Rule Evaluation Specification.
6. Synlibra Resource and Package Standard.
7. Synlibra Agent Integration Specification.
8. Synlibra Dashboard Specification.
9. Dashboard API and synchronization specifications.
10. Existing cross-document consistency and related implementation documents.

This list is an inventory to verify, not permission to recreate documents.

**Do not regenerate, replace, or casually simplify an existing specification merely because its contents are not repeated in this handoff.**

Use this precedence:

1. Explicitly approved architectural decisions and corrections from the user.
2. The authoritative component specification for the component being implemented.
3. Related interface and shared-standard specifications.
4. This consolidated handoff for implementation order, cross-component coordination, and testing.
5. Existing implementation behavior, only where it does not contradict the approved specifications.

If two authoritative specifications genuinely conflict:
- Identify the exact conflicting requirements.
- Determine whether the conflict can be resolved by applying the established product boundaries or a previously approved decision.
- Resolve ordinary implementation details autonomously.
- Do not silently make a material product, security, legal, or architectural change.
- Record any unresolved material conflict and continue with independent work that does not depend on it.

Do not interpret a missing detail in this handoff as permission to ignore a requirement in an authoritative specification.

---

# Part II — Non-negotiable architecture

## 4. Single authoritative owner

Every major capability must have one authoritative owner.

| Capability | Authoritative owner |
|---|---|
| Local resource registry | Core |
| Local resource storage | Core |
| Retrieval | Core |
| Matching and rule evaluation | Core |
| Dependencies | Core |
| Local authorization | Core |
| Local enforcement | Core |
| Host-specific agent integration | Agent Integration |
| Agent lifecycle interception | Agent Integration |
| Organizational identity | Dashboard |
| Organizational policy administration | Dashboard |
| Signed organizational policy distribution | Dashboard |
| Central organizational records | Dashboard |
| Portable package format | Shared Resource Package Standard |

Adapters and interfaces may expose capabilities, but they must not create competing authoritative implementations.

## 5. Local-first operation

Core must operate independently of Dashboard.

Organizational enrollment adds organizational requirements; it must not turn Dashboard into a runtime dependency for ordinary local operation.

When Dashboard connectivity is lost:
- Core continues enforcing the last verified applicable policy.
- Core does not accept unverified replacement policies.
- Local audit records are retained for later synchronization.
- New organizational policy is not assumed to have arrived.
- Loss of connectivity does not automatically disable Synlibra.

Apply the precise freshness and offline-policy rules defined by the Dashboard and Core specifications.

## 6. Organizational policy snapshots

Use the approved complete-snapshot approach.

- Dashboard maintains a monotonically increasing tenant-wide policy sequence.
- Each machine receives a complete signed effective-policy snapshot for its applicable scope.
- A machine may skip tenant sequence numbers when the received bundle is explicitly a complete snapshot.
- Sequence numbers must never move backward.
- Core validates the snapshot's signature, authority, tenant, machine scope, and sequence.
- Core activates an accepted snapshot atomically.
- An invalid snapshot must not partially change active policy.
- A complete snapshot includes all applicable mandatory policy state, not merely a set of changes.

Do not introduce policy deltas as an alternative implementation unless a later approved specification explicitly requires them.

## 7. Package integrity and trust

Package validation must follow the Shared Resource Package Standard.

The established integrity model includes:
- Hashing every payload file, including each `resource.json`.
- A manifest declaring every payload file and its digest.
- A canonical manifest digest that excludes its own digest field.
- A signature covering the canonicalized manifest, including the manifest digest.
- Signature files excluded from the payload file-hash list.
- Rejection of undeclared payload files.
- Verification of all declared hashes.
- Verification of signatures against an independently established trust anchor.

A valid signature alone does not establish that a publisher is trusted.

A package must never establish its own trust by supplying an untrusted key and claiming that key is authoritative.

Import must validate, authorize, and activate the package atomically. Failed imports must not leave partially activated resources.

## 8. Organizational signing-key bootstrap

The initial organizational trust anchor must be established independently of the policy it will later authenticate.

The enrollment sequence must:
1. Establish the intended tenant and enrollment authority through an authenticated enrollment process.
2. Generate or establish the machine's cryptographic identity.
3. Authenticate the enrollment response.
4. Establish the authorized organizational signing trust anchor.
5. Verify the initial signed policy using that established trust.
6. Activate the initial policy only after all required checks pass.

A signing key delivered inside an untrusted policy cannot establish its own authority.

## 9. Agent enforcement capabilities

The integration must distinguish three capability levels.

| Level | Capability | What may be claimed |
|---|---|---|
| 1 | Advisory retrieval | Synlibra supplied relevant information or recommendations. |
| 2 | Lifecycle enforcement | The integration verified interception at the relevant host lifecycle point. |
| 3 | Execution enforcement | The integration verified enforcement at the execution boundary. |

A successful Core evaluation does not prove that the host received, displayed, or obeyed the result.

Only a verified host integration may report successful interception or blocking.

If a host cannot guarantee interception, report the behavior as advisory. Do not represent an unverified action as enforced.

## 10. Acknowledgment identity

Core must not treat client-supplied employee identifiers or timestamps as proof of acknowledgment.

Verified acknowledgment requires:
- Authenticated user identity through a trusted local identity mechanism.
- Evidence that the host integration established the actual acknowledgment action.
- A reliable association between the authenticated identity and that action.
- A recorded event suitable for audit.

If the host cannot establish these conditions, the event must not be represented as a verified acknowledgment.

Keep employee acknowledgment distinct from administrator approval.

---

# Part III — Cross-component operational contracts

## 11. Request and evaluation flow

The intended flow is:

1. An agent integration receives a host request or lifecycle event.
2. The adapter translates the relevant information into the common Synlibra contract.
3. Core authenticates the local caller and establishes its authorized principal.
4. Core determines applicable scope and permissions.
5. Core performs the required resource retrieval and matching.
6. Core evaluates mandatory rules and dependencies.
7. Core returns an appropriately classified result.
8. The adapter presents, injects, intercepts, or enforces the result according to its verified capability level.
9. Relevant events are recorded and synchronized when applicable.

The adapter must not bypass Core authorization by directly reading protected resource storage.

## 12. Authorization and matching order

Follow the authoritative Core Authorization and Core Matching specifications.

The overall security principle is:

- Establish caller identity.
- Establish scope.
- Determine authorization.
- Apply organizational restrictions.
- Perform only authorized retrieval and evaluation.
- Return results with sufficient information to distinguish success, denial, uncertainty, and failure.

Do not allow matching results to grant permissions.

Do not allow an adapter to override Core authorization.

Do not allow a user-level preference to override a mandatory organizational restriction.

## 13. Matching and evaluation

The established matching model includes:
- Tier 1 mandatory rules.
- Tier 2 conditional rules.
- Deterministic matching as the default.
- Three-valued evaluation: `true`, `false`, and `unknown`.
- Dependency evaluation.
- Explicit handling of authority conflicts.
- No silent truncation of mandatory rules.

An unknown result must not silently become a successful result.

If evaluation is incomplete, the response must identify that fact rather than pretending that all applicable rules were evaluated.

Optional semantic search may be added only as an explicitly separate capability. It must not silently replace deterministic evaluation or change the meaning of mandatory rules.

## 14. Resource lifecycle

Core is responsible for the resource lifecycle.

Operations must respect:
- Resource identity.
- Versioning.
- Dependencies.
- Authorization.
- Organizational restrictions.
- Package integrity.
- Atomic activation.
- Audit requirements.
- Existing retention and rollback rules.

Do not create a second resource lifecycle inside Agent Integration or Dashboard.

## 15. Local API and IPC

Follow the Core API and wire-protocol specification.

The established implementation direction includes:
- Windows named pipes on Windows.
- Unix domain sockets on supported Unix-like platforms.
- No TCP listener by default.
- Length-prefixed UTF-8 JSON messages.
- Authenticated operating-system peer identity.
- Explicit request and response contracts.
- Validation of message sizes and input structures.
- Defined error behavior.

Do not substitute an unauthenticated local network service for the specified IPC mechanism.

## 16. Dashboard synchronization

Dashboard synchronization must:
- Authenticate the enrolled machine.
- Verify tenant and machine identity.
- Validate the signed policy snapshot.
- Enforce sequence monotonicity.
- Validate machine and organizational scope.
- Activate accepted policy atomically.
- Queue locally generated audit records when offline.
- Avoid treating an unverified client assertion as authoritative organizational evidence.

The Core and Dashboard must agree on the exact serialized contracts, identifiers, sequence handling, signature validation, error handling, and synchronization semantics.

## 17. Subscription lapse and recovery

The approved lapse behavior must be preserved.

During the grace period:
- Main Administrators may access Dashboard for renewal or organizational data export.
- Other administrators and employees lose Dashboard access as specified.
- Ordinary machine synchronization and new policy delivery are suspended.
- Local Core continues enforcing the last verified organizational policy.
- Local audit records are retained for later synchronization.
- No local resource deletion occurs merely because a subscription lapses.

After the grace period, organizational resources are not automatically deleted. Their access follows the approved subscription and retention rules.

Renewal should restore synchronization without unnecessary re-enrollment when the existing machine identity and policy relationship remain valid.

Do not invent a new lapse model.

---

# Part IV — Cross-specification gap analysis

## 18. Required reconciliation

The agent must perform a repository-level reconciliation before implementation.

For every specification, identify:
- Its authoritative file and version.
- Its owning component.
- Its dependencies.
- Its required interfaces.
- Its implementation status.
- Its test coverage.
- Any contradictions or missing contracts.

Do not treat this handoff's inventory as proof that a file exists or that its contents have been implemented.

## 19. Cross-specification verification matrix

| Area | Required verification |
|---|---|
| Core and Database | Data model, transactions, indexes, migrations, storage ownership, consistency, recovery. |
| Database and Authorization | Principal identity, permission storage, scope boundaries, revocation behavior. |
| Core and Core API | Request contracts, errors, identity propagation, version compatibility. |
| Authorization and Matching | Authorization precedes protected access; matching cannot grant permissions. |
| Matching and Resource Standard | Resource metadata, rule representation, dependencies, evaluation semantics. |
| Resource Standard and Core | Package validation, import/export, integrity, version compatibility, atomic activation. |
| Core and Agent Integration | API contracts, caller identity, retrieval results, enforcement capability reporting. |
| Agent Integration and host applications | Actual interception points, lifecycle guarantees, acknowledgment evidence, failure behavior. |
| Core and Dashboard | Enrollment, machine identity, signed snapshots, policy scope, offline behavior. |
| Dashboard and Sync API | Authentication, tenant isolation, sequencing, replay resistance, synchronization recovery. |
| Dashboard and administration | Permissions, delegation, scope, auditability, notification and approval requirements. |
| All components | Consistent identifiers, timestamps, versioning, errors, logging, security assumptions. |

## 20. Specific implementation gaps to investigate

The following are verification targets, not assertions that the specifications are deficient.

### 20.1 Database and storage
Confirm:
- Every authoritative entity has a defined persistence model.
- Foreign keys and integrity constraints are appropriate.
- Transactions cover operations that must be atomic.
- Migration behavior is safe and repeatable.
- Concurrent access is handled correctly.
- Recovery behavior is tested.
- Storage cannot be bypassed to evade authorization.

The established Core direction includes SQLite WAL, blob storage, UUIDv7 identifiers, UTC RFC3339 timestamps, and SHA-256 integrity checks where specified.

### 20.2 API and IPC
Confirm:
- Authentication occurs before protected operations.
- Peer identity is bound to the request principal.
- Request and response schemas are consistent.
- Invalid and oversized requests are rejected.
- Timeouts, disconnections, and partial messages are handled.
- Version incompatibility is explicit.
- Error responses do not leak protected information.

### 20.3 Authorization
Confirm:
- Default-deny behavior where no grant exists.
- Correct principal, resource, action, and scope evaluation.
- Organizational restrictions cannot be overridden locally.
- Revocation invalidates relevant cached authorization state.
- Administrative authority is scoped correctly.
- Protected content is not exposed before authorization.

### 20.4 Matching
Confirm:
- Mandatory rules are always considered.
- Unknown is handled explicitly.
- Dependencies are resolved consistently.
- Conflicts are deterministic and explainable.
- Evaluation failures are distinguishable from negative matches.
- Mandatory evaluation cannot be silently truncated.
- Results are reproducible for identical inputs and policy state.

### 20.5 Resource packages
Confirm:
- All payload files are accounted for.
- Hash and signature verification use canonical representations.
- Trust anchors are independently established.
- Undeclared files are rejected.
- Import authorization is enforced.
- Failed imports leave no partial activation.
- Version compatibility is handled explicitly.

### 20.6 Agent Integration
Confirm:
- Adapters use Core rather than duplicating Core logic.
- Host capability claims are evidence-based.
- Lifecycle hooks are tested against actual host behavior.
- Acknowledgment evidence is trustworthy.
- Adapter failures are visible.
- Advisory behavior is not mislabeled as enforcement.

### 20.7 Dashboard and synchronization
Confirm:
- Tenant and machine isolation.
- Signed snapshot verification.
- Sequence monotonicity.
- Atomic policy activation.
- Offline operation and queued audit recovery.
- Permission scope and administrative delegation.
- Subscription lapse and renewal behavior.

### 20.8 Administration and compliance
Preserve necessary security and compliance controls while avoiding unnecessary administrative complexity.

Use the existing specifications and approved simplification decisions. Do not introduce duplicate approval systems, incident engines, notification systems, review workflows, retention engines, or reporting mechanisms when an existing shared mechanism already provides the required behavior.

Trust authorized administrators within their existing permissions and scope restrictions, with appropriate audit records.

Do not reintroduce routine approvals or acknowledgments that were deliberately removed or simplified.

---

# Part V — Required implementation artifacts

## 21. Machine-readable contracts

Where the specifications require them, produce and maintain:
- JSON Schemas.
- API request and response schemas.
- Wire-protocol definitions.
- Database migrations.
- Package manifest schemas.
- Policy snapshot schemas.
- Shared enumerations and error codes.
- Test fixtures.
- Compatibility and version declarations.

These artifacts must be treated as implementation contracts, not informal documentation.

Avoid maintaining multiple conflicting copies of the same schema.

Where possible, generate validation code and tests from the authoritative schemas.

## 22. Traceability

Maintain a traceability record linking:
- Specification requirement.
- Implemented component.
- Source files or modules.
- Tests that verify it.
- Current implementation status.

Every required behavior must have a traceable implementation and a corresponding test or a documented reason why it cannot yet be tested.

Do not mark a requirement complete merely because a function or interface exists.

## 23. Repository documentation

Keep documentation synchronized with actual implementation.

Update:
- Build and installation instructions.
- Development setup.
- Configuration.
- API and protocol documentation.
- Migration instructions.
- Test instructions.
- Security assumptions.
- Known limitations.
- Supported platforms and agent integrations.

Do not claim a feature or platform is supported merely because its interface has been defined.

---

# Part VI — Implementation sequence

## 24. General phase rules

Implement in dependency order. Do not start by building every component independently and attempting to connect them at the end.

Each phase must have:
1. Defined scope.
2. Explicit prerequisites.
3. Implementation work.
4. Unit and component tests.
5. Integration tests appropriate to the phase.
6. Security and failure-path tests where relevant.
7. Regression testing of completed phases.
8. A written completion report.

**A phase is not complete merely because its code compiles.**

The agent must autonomously proceed to the next phase when all prerequisites and acceptance criteria are met.

## 25. Phase 0 — Greenfield Project Architecture and Development Foundation

### Objective

Establish the complete development foundation for a new Synlibra codebase, starting from an empty project.

There is no existing Synlibra implementation to preserve, migrate, or reconcile. The agent must design and establish the initial project structure using the authoritative Synlibra specifications and this implementation handoff.

The separate Standing Rules project is not the foundation of Synlibra. It may be inspected for useful implementation patterns, algorithms, or lessons, but Synlibra must have its own architecture, codebase, dependencies, and development history.

### 25.1 Specification review and requirements extraction

Before creating the architecture:

1. Read all supplied authoritative Synlibra specifications.
2. Identify every component, subsystem, interface, and dependency.
3. Extract implementation requirements and acceptance criteria.
4. Identify shared contracts and authoritative ownership boundaries.
5. Identify required technologies, protocols, formats, and cryptographic mechanisms.
6. Identify cross-specification conflicts, ambiguities, and missing technical details.
7. Resolve ordinary engineering details independently.
8. Record material unresolved decisions rather than silently inventing product requirements.

Do not rewrite the supplied specifications as a substitute for implementing them.

### 25.2 Technology and architecture selection

Design the initial Synlibra architecture based on the actual requirements.

Determine and document:

- Primary implementation language and rationale.
- Supported operating systems and platform-specific considerations.
- Project and module structure.
- Core process architecture.
- Database and storage integration.
- Local IPC architecture.
- Cryptographic library choices.
- Configuration and logging approach.
- API and schema validation approach.
- Dependency management.
- Build and packaging system.
- Test framework and test organization.
- Development and release tooling.

Prefer mature, maintained dependencies and straightforward architecture.

Avoid unnecessary frameworks, services, abstractions, or external dependencies.

Do not select technologies merely because they were used in the Standing Rules project.

### 25.3 Component and module architecture

Establish clear module boundaries for:

- Synlibra Core.
- Database and storage.
- Resource lifecycle.
- Authorization.
- Matching and rule evaluation.
- Shared Resource Package Standard implementation.
- Core API and IPC.
- Agent Integration common contract.
- Agent-specific adapters.
- Dashboard communication and policy synchronization.
- Shared schemas and contracts.
- Test infrastructure.

These are logical ownership boundaries. They do not require separate executables or services unless the specifications justify them.

Maintain the single-authoritative-owner architecture defined in this handoff.

### 25.4 Initial repository creation

Create the new Synlibra repository structure and initialize the required development environment.

Establish:

- Source directories.
- Module and package definitions.
- Dependency manifests and lockfiles.
- Build configuration.
- Test directories.
- Shared schema and contract directories.
- Documentation structure.
- Development scripts.
- Formatting and linting configuration.
- Version-control configuration.
- Appropriate ignore rules.
- Continuous integration configuration where practical.

The repository must be usable by another developer or coding agent without reconstructing the setup process.

Do not introduce Dashboard implementation, agent-specific integrations, or unrelated product features prematurely.

### 25.5 Foundational engineering conventions

Establish consistent conventions for:

- Error types and error propagation.
- Logging and diagnostic events.
- Configuration validation.
- Identifier generation.
- Time representation.
- Serialization and schema validation.
- Input validation.
- Database access.
- Transaction boundaries.
- Cryptographic operations.
- Resource cleanup and shutdown.
- Context cancellation and timeouts.
- Test fixtures and temporary resources.

Follow the authoritative specifications for established conventions, including UUIDv7 identifiers, UTC RFC3339 timestamps, SHA-256 integrity checks, and Ed25519 signatures where applicable.

Avoid creating multiple competing implementations of shared functionality.

### 25.6 Security foundation

Establish the security architecture before implementing protected operations.

Document and prepare the implementation foundations for:

- Local process identity.
- Authenticated IPC.
- Permission-aware request handling.
- Secure secret and key handling.
- Cryptographic trust boundaries.
- Safe configuration storage.
- Input and message-size limits.
- Secure logging practices.
- Failure handling.
- Tenant and machine identity boundaries for later organizational functionality.

Do not implement temporary unauthenticated access mechanisms that could accidentally become permanent production behavior.

Test-only access must be explicitly restricted to test environments.

### 25.7 Test infrastructure

Establish the test infrastructure before beginning substantive feature implementation.

Provide:

- Unit test support.
- Component and integration test support.
- Database test fixtures.
- IPC test fixtures.
- Cryptographic and signature test fixtures.
- Package validation fixtures.
- API contract tests.
- Security and authorization test support.
- Regression test organization.
- Test reporting.
- Reproducible test execution.

Create initial smoke tests that verify the project builds, initializes, runs, and shuts down correctly.

The testing infrastructure must support the continuous implementation cycle in Part VII of this handoff.

### 25.8 Standing Rules project review

The Standing Rules project may be inspected as a reference only.

The agent may identify useful ideas or proven implementation techniques, but must:

- Keep Synlibra architecturally independent.
- Avoid importing unnecessary legacy assumptions.
- Avoid adding a dependency on the Standing Rules project.
- Avoid copying code without first establishing that it is appropriate, compatible, maintainable, and properly licensed.
- Document any proposed reuse and its justification.

No reuse is required.

### 25.9 Phase 0 deliverables

Produce:

1. New Synlibra repository and project structure.
2. Architecture and technology decision document.
3. Component and module dependency map.
4. Specification-to-implementation requirements matrix.
5. Shared contract and schema inventory.
6. Security architecture foundation.
7. Build and development environment.
8. Test infrastructure.
9. Initial automated smoke tests.
10. Development and build instructions.
11. Updated implementation status document.
12. List of material unresolved decisions, if any.

### 25.10 Phase 0 acceptance criteria

Phase 0 is complete only when:

- The new Synlibra codebase exists independently of Standing Rules.
- All supplied authoritative specifications have been reviewed.
- The architecture reflects the approved product boundaries.
- Technology choices are documented and justified.
- Module ownership and dependencies are clear.
- The project builds reproducibly.
- Initial startup and shutdown tests pass.
- Test infrastructure is operational.
- Security foundations are established.
- Documentation allows another developer or agent to build and test the project.
- No material architectural contradiction is being silently ignored.

Run the complete Phase 0 test suite, fix defects, and repeat testing until all required tests pass.

Once Phase 0 is complete, preserve its tests as the permanent regression baseline and proceed automatically to Phase 1 — Core Project Foundation.

**Phase 0 must establish a sound foundation, not become an excuse for prolonged planning. Make the necessary ordinary engineering decisions, document them, and move into implementation.**

## 26. Phase 1 — Core project foundation

Tasks:
- Establish the Core project structure.
- Establish build configuration.
- Establish application startup and shutdown.
- Establish configuration handling.
- Establish structured logging and diagnostics.
- Establish error handling conventions.
- Establish test infrastructure.
- Establish supported-platform build targets.

Acceptance:
- Reproducible builds.
- Startup and shutdown tests.
- Configuration validation tests.
- Logging and error-path tests.
- No unexplained build failures.

## 27. Phase 2 — Core database and storage

Tasks:
- Implement the authoritative database schema.
- Implement migrations.
- Implement database initialization.
- Implement storage abstractions.
- Implement transaction boundaries.
- Implement resource and metadata persistence.
- Implement integrity checks.
- Implement concurrency and recovery behavior.

Follow the Core Database Specification. Do not invent a replacement schema simply to make implementation easier.

Acceptance:
- Fresh database creation works.
- Migrations work from supported prior versions.
- Transaction rollback works.
- Concurrent operations behave correctly.
- Integrity constraints are enforced.
- Recovery behavior is tested.
- Existing database tests pass.

## 28. Phase 3 — Local IPC and Core API foundation

Tasks:
- Implement the specified local IPC transports.
- Implement message framing.
- Implement request and response validation.
- Implement peer authentication.
- Bind authenticated peer identity to the request context.
- Implement error handling and protocol version behavior.
- Add health and readiness operations where specified.

Acceptance:
- Authenticated local communication works.
- Unauthorized callers cannot access protected operations.
- Malformed, partial, and oversized messages are handled safely.
- Disconnection and timeout behavior is tested.
- No default unauthenticated TCP listener exists.
- API contract tests pass.

## 29. Phase 4 — Principal and authorization system

Tasks:
- Implement principal identity.
- Implement permission representation.
- Implement resource and action authorization.
- Implement scope evaluation.
- Implement organizational restriction handling where applicable.
- Implement revocation and cache invalidation.
- Connect authorization to Core API request handling.

Acceptance:
- Default-deny behavior works where required.
- Cross-scope access is rejected.
- Organizational restrictions cannot be overridden.
- Revocation takes effect as specified.
- Protected content is never exposed before authorization.
- Authorization tests pass.

## 30. Phase 5 — Resource lifecycle

Tasks:
- Implement resource registration.
- Implement resource identity and version handling.
- Implement resource metadata.
- Implement resource update and removal behavior.
- Implement dependencies and relationships as specified.
- Implement lifecycle audit events.
- Enforce authorization on all lifecycle operations.

Acceptance:
- Resource lifecycle operations are consistent.
- Invalid transitions are rejected.
- Unauthorized lifecycle changes fail.
- Transactions preserve consistency.
- Resource lifecycle regression tests pass.

## 31. Phase 6 — Shared Resource Package Standard

Tasks:
- Implement package creation and parsing.
- Implement manifest validation.
- Implement file inventory and digest verification.
- Implement canonicalization.
- Implement signature verification and trust-anchor handling.
- Implement import authorization.
- Implement atomic import and activation.
- Implement export behavior.
- Implement compatibility validation.

Acceptance:
- Valid packages import successfully.
- Tampered packages are rejected.
- Undeclared files are rejected.
- Untrusted keys cannot establish their own authority.
- Unauthorized packages cannot be activated.
- Failed imports do not leave partial state.
- Package tests and Core lifecycle regression tests pass.

## 32. Phase 7 — Matching and rule evaluation

Tasks:
- Implement deterministic matching.
- Implement Tier 1 mandatory rules.
- Implement Tier 2 conditional rules.
- Implement three-valued evaluation.
- Implement dependency resolution.
- Implement conflict handling.
- Implement mandatory-rule completeness checks.
- Implement explainable evaluation results.

Acceptance:
- Matching follows the authoritative specification.
- Unknown results remain explicit.
- Mandatory rules cannot be silently skipped.
- Dependencies and conflicts are deterministic.
- Identical inputs and state produce reproducible results.
- Matching and authorization remain separate.
- Evaluation tests pass.

## 33. Phase 8 — Complete Core API

Tasks:
- Expose the required resource operations.
- Expose retrieval and matching operations.
- Expose rule-evaluation results.
- Expose permission-aware operations.
- Expose lifecycle and diagnostic operations.
- Complete API error and version handling.
- Verify all operations through authenticated IPC.

Acceptance:
- The specified Core API is implemented.
- All protected operations enforce authorization.
- API responses match their schemas.
- End-to-end Core API tests pass.
- Earlier database, IPC, authorization, lifecycle, package, and matching tests remain green.

## 34. Phase 9 — Agent Integration common contract

Tasks:
- Implement the common adapter contract.
- Implement host capability declarations.
- Implement Core communication.
- Implement lifecycle event translation.
- Implement advisory retrieval.
- Implement enforcement-result reporting.
- Implement acknowledgment evidence handling.
- Implement adapter diagnostics and failure reporting.

Acceptance:
- Adapters do not duplicate Core logic.
- Capability declarations are accurate.
- Unverified interception is never reported as verified enforcement.
- Acknowledgment claims require sufficient evidence.
- Common contract tests pass.

## 35. Phase 10 — Dashboard enrollment and policy synchronization

Tasks:
- Implement machine enrollment.
- Implement machine identity handling.
- Implement authenticated bootstrap.
- Establish organizational signing trust.
- Implement complete signed policy snapshots.
- Implement tenant-wide sequence validation.
- Implement scope validation.
- Implement atomic policy activation.
- Implement offline audit queueing and synchronization recovery.

Acceptance:
- Enrollment establishes trust independently of policy.
- Invalid signatures and scopes are rejected.
- Sequence rollback is rejected.
- Complete snapshots activate atomically.
- Offline Core behavior follows the approved rules.
- Queued audit records synchronize correctly after recovery.
- Core and Dashboard integration tests pass.

## 36. Phase 11 — Dashboard administration and compliance

Tasks:
- Implement organizational administration according to the Dashboard specifications.
- Implement administrator identity and permissions.
- Implement scope enforcement and delegation.
- Implement policy management.
- Implement central audit and compliance records.
- Implement required notifications and exceptional review mechanisms.
- Implement subscription lapse and renewal behavior.
- Implement approved export, retention, and legal-hold requirements.

Acceptance:
- Administrative permissions and scope are enforced.
- Required audit events are recorded.
- Mandatory controls remain effective.
- Simplified administrative workflows remain simplified.
- Subscription behavior matches the approved requirements.
- Dashboard integration and security tests pass.

## 37. Phase 12 — Production hardening

Tasks:
- Complete system-wide regression testing.
- Complete cross-component integration testing.
- Test security boundaries.
- Test failure recovery.
- Test offline and reconnection behavior.
- Test upgrades and migrations.
- Test installation and removal.
- Test supported platform builds.
- Verify operational documentation.
- Resolve outstanding implementation defects.

Acceptance:
- All required test suites pass.
- No unresolved critical or high-severity implementation defects remain.
- Cross-component behavior is verified.
- Security and recovery behavior is tested.
- Known limitations are documented honestly.
- Release readiness is based on evidence, not assumptions.

---

# Part VII — Mandatory continuous testing and autonomous progression

## 38. The required implementation cycle

This section is mandatory for every implementation phase and every meaningful development increment.

The coding agent must follow this cycle:

**Implement → Test → Diagnose → Fix → Retest → Full Phase Regression → Cross-Phase Integration Test → Complete → Continue.**

Do not implement every phase first and defer testing until the end.

Do not treat a successful build as proof that a phase works.

## 39. Test each phase independently

For the phase currently under development:

1. Implement a coherent portion of the phase.
2. Run its relevant unit tests.
3. Run component tests.
4. Run applicable integration tests.
5. Run relevant security and failure-path tests.
6. Record failures.
7. Diagnose the root cause of each failure.
8. Fix the underlying defect.
9. Rerun the failed tests.
10. Rerun the complete phase test suite.

Repeat until the required tests pass.

If a phase is too large to test as one increment, divide its work into smaller independently testable increments. Do not postpone testing until the entire phase is finished.

## 40. Fix failures properly

When a test fails:
- Determine whether the defect is in implementation, test setup, test assumptions, or an external dependency.
- Identify the root cause.
- Fix the actual defect.
- Rerun the failing test.
- Run the broader relevant test suite.
- Run the complete phase suite again.

Do not:
- Delete a valid test to obtain a passing result.
- Weaken assertions merely to make implementation pass.
- Skip a test without documenting why it cannot run.
- Replace a required integration test with a mock and claim real integration has been verified.
- Hide failures behind a successful build.
- Mark a phase complete while required tests are failing.

If a test is genuinely incorrect, document why, correct it, and preserve the intended requirement being tested.

If a test cannot run because an external service, credential, host application, or platform is unavailable, record the limitation explicitly. Use appropriate local tests or simulations where useful, but label them accurately.

## 41. Maintain a growing regression baseline

Every completed phase becomes part of the permanent regression baseline.

When implementing a later phase:
- Run the new phase's tests.
- Run relevant tests from every previously completed phase.
- Run the full existing regression suite at appropriate integration checkpoints.
- Add regression tests for every defect discovered.
- Preserve those tests for future phases.

A fix in a later phase must not silently break a completed earlier phase.

The regression baseline grows throughout development. It is not discarded or replaced at each phase boundary.

## 42. Use completed phases to test the current phase

This is a specific requirement, not an optional quality improvement.

The agent must use completed components as real test foundations for the component currently being developed.

Examples:

| Current work | Previously completed components used for verification |
|---|---|
| Database implementation | Project foundation, migration and storage tests |
| IPC/API implementation | Database and authenticated process foundation |
| Authorization | Database, IPC, and authenticated request identity |
| Resource lifecycle | Database, IPC, authorization |
| Package implementation | Database, lifecycle, authorization, storage |
| Matching | Resource metadata, dependencies, authorization boundaries |
| Complete Core API | All completed Core components |
| Agent Integration | Core API, retrieval, matching, authorization |
| Dashboard enrollment | Core identity, IPC, authorization, package/signature foundations |
| Policy synchronization | Enrollment, trust bootstrap, policy validation, atomic activation |
| Dashboard administration | Identity, authorization, policy, audit, synchronization |
| Production hardening | Every completed component and all available real integrations |

The purpose is to discover problems at component boundaries while the responsible phase is still being implemented.

For example, when developing Agent Integration, do not test only a mocked Core API. Use the completed Core implementation wherever possible. When developing Dashboard synchronization, exercise the actual Core policy-verification and activation path.

Mocks are acceptable for isolated unit tests. They are not sufficient evidence that real components integrate correctly.

## 43. Cross-phase integration gates

At minimum, run cross-phase integration tests at these checkpoints:

- After Phase 3: database, startup, IPC, and authenticated communication.
- After Phase 4: authenticated IPC and authorization.
- After Phase 6: authorization, lifecycle, package validation, and atomic activation.
- After Phase 7: resource storage, authorization, dependencies, and matching.
- After Phase 8: complete Core end-to-end workflows.
- After Phase 9: Core API and Agent Integration.
- After Phase 10: Core, enrollment, trust bootstrap, and Dashboard synchronization.
- After Phase 11: complete organizational workflows.
- During Phase 12: complete system-wide regression and integration.

The agent may run additional integration tests earlier whenever useful.

## 44. Autonomous progression

The coding agent is expected to continue without repeatedly asking the user for permission.

When a phase satisfies its acceptance criteria:
1. Record its completion.
2. Preserve its tests in the regression suite.
3. Update the traceability record.
4. Identify the next phase's prerequisites.
5. Begin the next phase automatically when those prerequisites are met.

Do not stop after each phase merely to ask whether to continue.

Do not stop after producing a report if there is still authorized implementation work to perform.

The agent should ask the user only when a genuine material decision is unavoidable, such as:
- An unresolved product or architectural decision that cannot be derived from approved specifications.
- A material security or legal choice not already decided.
- A required external credential or account that the user must supply.
- A destructive or externally consequential action requiring explicit authorization.
- An irreconcilable specification conflict.

Routine implementation details, ordinary bug fixes, test selection, and phase progression are not reasons to interrupt the user.

## 45. Handling blockers

When blocked:
- Identify the precise blocker.
- Determine what work depends on it.
- Continue with independent work that can safely proceed.
- Use test doubles or simulations only where appropriate.
- Clearly distinguish simulated behavior from verified external integration.
- Record what remains unverified.
- Return to the blocked work when the dependency becomes available.

Do not silently change an approved specification to work around a blocker.

Do not allow one blocked integration to unnecessarily stop unrelated implementation work.

## 46. Phase completion report

A phase completion report must include:

- What was implemented.
- Which specifications and requirements were addressed.
- Tests executed.
- Test results.
- Defects discovered and fixes made.
- Regression tests executed.
- Cross-phase integration tests executed.
- Any tests not run and the reason.
- Any remaining limitations.
- Whether acceptance criteria are satisfied.
- Which phase is next.

A phase cannot be reported as complete if required tests remain failing or have not been performed.

## 47. Final system-wide verification

At the end of implementation, perform a complete system-wide verification.

This must include:
- Full unit test suite.
- Full component test suite.
- Full integration test suite.
- Full regression suite.
- API contract tests.
- Database and migration tests.
- Authorization and scope tests.
- Package integrity and signature tests.
- Matching and dependency tests.
- Agent Integration tests against actual available hosts.
- Dashboard enrollment and synchronization tests.
- Offline and reconnection tests.
- Security and failure-path tests.
- Installation, upgrade, and recovery tests.
- Supported-platform builds.

Fix defects found during final verification and repeat the affected tests and relevant full regression/integration suites.

Do not declare the system complete while required tests are failing.

If some external integrations cannot be tested because the necessary real environment is unavailable, report exactly what was tested, what was simulated, and what remains unverified. Do not misrepresent simulated results as production verification.

---

# Part VIII — Coding agent operating instructions

## 48. Work independently and preserve approved decisions

The agent should make ordinary engineering decisions independently.

It should not repeatedly ask the user to approve:
- File organization.
- Internal implementation details.
- Routine refactoring.
- Test structure.
- Error handling consistent with the specifications.
- Non-material naming choices.
- Normal bug fixes.
- The next phase after successful completion.

The agent must preserve approved product boundaries and architectural decisions.

If it believes an existing decision is technically unsound, it should explain the concrete issue and propose the smallest correction rather than silently replacing the architecture.

## 49. Avoid unnecessary scope expansion

Do not:
- Rebuild components that already meet their specifications.
- Add unnecessary administrative approvals.
- Duplicate shared mechanisms.
- Introduce additional services without a demonstrated need.
- Create parallel policy or authorization engines.
- Introduce speculative features that are not required.
- Replace deterministic behavior with opaque behavior.
- Make Dashboard mandatory for standalone Core.
- Turn Agent Integration into a second Core.

Implement what the specifications require, not an unnecessarily expanded interpretation of them.

## 50. Security and reliability take precedence over shortcuts

Do not sacrifice:
- Authentication.
- Authorization.
- Tenant isolation.
- Scope restrictions.
- Cryptographic verification.
- Atomic state changes.
- Audit integrity.
- Safe failure behavior.
- Data consistency.

If a shortcut compromises one of these properties, do not take it.

## 51. Code quality

Use:
- Clear module boundaries.
- Explicit interfaces.
- Consistent error handling.
- Structured logging.
- Input validation.
- Reproducible builds.
- Automated tests.
- Maintainable migrations.
- Versioned contracts.

Avoid:
- Hidden global state.
- Silent failure.
- Unbounded retries.
- Unauthenticated local access.
- Duplicate business logic.
- Broad exception swallowing.
- Hard-coded secrets.
- Tests that merely repeat implementation assumptions.

## 52. Progress tracking

Maintain a concise, current implementation status document in the repository.

It must identify:
- Current phase.
- Completed phases.
- Active work.
- Test status.
- Regression status.
- Integration status.
- Known blockers.
- Next action.

Update it as work progresses so that another agent or developer can resume without reconstructing the entire history.

Do not make the user manually maintain this status.

---

# Part IX — Initial assignment and boundaries

## 53. Immediate assignment: Phase 0 and Phase 1 preparation

Begin with Phase 0 repository and specification reconciliation.

Do not assume the repository is empty or that all specifications need to be rewritten.

Once Phase 0 is complete, proceed directly into Phase 1 unless a genuine blocker prevents it.

Then continue through the implementation sequence as prerequisites and acceptance criteria are met.

## 54. Initial implementation exclusions

The initial Core foundation and authenticated IPC work must not expand into unrelated features.

Unless already required by the relevant phase specification, do not prematurely implement:
- Dashboard enrollment.
- Tenant policy signing and synchronization.
- Agent-specific integrations.
- Full matching and rule evaluation.
- Semantic search.
- Tool execution.
- Arbitrary agent workflows.
- User interface work.
- Advanced analytics.

These are addressed in their appropriate later phases.

If early resource operations are needed for testing, they must not become a permanent authorization bypass. Use a restricted bootstrap or test principal until the full authorization implementation is complete.

## 55. Definition of overall completion

Synlibra implementation is complete only when:

1. All required specifications have been implemented or their remaining exceptions are explicitly documented.
2. All required phases meet their acceptance criteria.
3. The full required test suites pass.
4. Completed phases have been regression-tested throughout later development.
5. Cross-component integration has been verified.
6. Security and failure behavior have been tested.
7. External integration limitations are accurately disclosed.
8. Documentation reflects actual implementation.
9. No unresolved critical implementation defects remain.
10. The final status report accurately distinguishes completed, partially completed, simulated, and unverified functionality.

**The governing operating principle is simple: implement a phase, test it, fix it, retest it, regression-test completed work, verify integration, and then autonomously continue. Repeat until the complete system meets its specifications.**

The user should not have to act as project manager or manually coordinate the coding agent's testing and progression.
