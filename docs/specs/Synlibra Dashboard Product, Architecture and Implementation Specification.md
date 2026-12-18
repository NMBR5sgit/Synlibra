# Synlibra Dashboard
## Product, Architecture and Implementation Specification

**Document type:** Authoritative implementation specification  
**Version:** 2.0  
**Status:** Implementation baseline  
**Product:** Synlibra Dashboard  
**Depends on:** Synlibra Core 2.0, Synlibra Agent Integration 2.0, Shared Resource Package Standard

---

# 1. Purpose and product boundary

Synlibra Dashboard is the separate commercial organizational administration and compliance service for Synlibra.

It provides centralized management of organizational policies, managed resources, users, machines, administrative permissions, acknowledgments, incidents, audit records, retention, legal holds, licensing, and organizational reporting.

Synlibra Core remains the local resource engine and enforcement authority on each enrolled machine.

Dashboard issues and manages organizational policy. Core verifies and enforces the last accepted policy locally.

Dashboard must not become a runtime dependency for ordinary local resource retrieval or agent operation.

Dashboard does not directly inspect local prompts, conversations, model inputs, unrelated files, or arbitrary machine activity.

# 2. Architectural principles

- Keep Core and Dashboard separate products.
- Local enforcement remains in Core.
- Dashboard communicates through authenticated, outbound-initiated machine connections.
- Do not require inbound connections to enrolled machines.
- Minimize data collection.
- Collect only information necessary for administration, policy enforcement, security, licensing, and agreed reporting.
- Preserve organizational auditability without creating unnecessary approvals or administrative work.
- Trust authorized administrators within their assigned permissions and scopes.
- Require additional review only for genuinely consequential actions.
- Preserve customer access to its own data.
- Legal holds and applicable retention obligations survive subscription termination.
- Do not silently discard offline evidence or pending synchronization records.

# 3. Deployment models

## 3.1 Hosted service

The hosted service initially runs on a managed VPS.

The initial deployment should favor a straightforward, recoverable architecture rather than premature microservices.

The hosted environment provides:

- Tenant isolation.
- Administrative web interface.
- API service.
- Relational database.
- Background synchronization and notification processing.
- Encrypted backup.
- Monitoring and operational alerting.
- Subscription and license management.

Do not store customer Core resource databases as a replacement for local Core. Dashboard stores organizational resources, policy records, administrative metadata, audit events, and other explicitly defined central records.

## 3.2 Self-hosted Enterprise

Provide a Docker-based self-hosted Enterprise deployment.

Initial commercial target: $20,000 per year with unlimited seats, subject to the final commercial agreement.

The self-hosted deployment must support:

- Customer-controlled infrastructure.
- Customer-controlled backup.
- Customer-controlled encryption keys.
- Documented upgrade and recovery procedures.
- License validation and renewal.
- The same core policy and synchronization contracts as hosted service.

Do not create separate policy semantics for hosted and self-hosted deployments.

# 4. Tenant and identity architecture

Every organization has an isolated tenant identity.

All tenant-owned data must be associated with an organization ID and protected by tenant-aware authorization at the API and data-access layers.

Tenant identity must never be accepted solely from an untrusted client-supplied value.

Every authenticated operation must establish:

- Tenant.
- Principal.
- Role and effective permissions.
- Applicable scope.
- Session.
- Correlation ID.

Cross-tenant access must be denied by default.

Database isolation may use a shared schema with mandatory tenant scoping initially, provided the implementation has comprehensive isolation tests. The architecture must allow stronger physical isolation later.

# 5. Administrative roles and permissions

Use granular permissions and scopes rather than a large collection of fixed, overlapping administrator roles.

Provide permission groups as reusable convenience templates.

Permissions cover:

- Organization settings.
- User and machine administration.
- Resource and policy administration.
- Acknowledgment administration.
- Incident management.
- Audit and reporting.
- Retention.
- Legal holds.
- Exports.
- Licensing and billing.
- Encryption/key configuration.
- Administrative delegation.
- Recovery.

A Main Administrator may delegate any permission, including Main Administrator authority.

Other administrators may delegate only permissions they are authorized to grant, and may not grant authority exceeding their own.

The system must always maintain at least one active Main Administrator. Operations that would leave an organization without one must be rejected.

Permission changes are effective promptly, audited, and reflected in active authorization checks.

Do not require routine recertification or independent approval for ordinary permission assignments.

A person losing administrative access must immediately lose the associated authority. Historical records remain intact.

# 6. Authentication and sessions

Use established password hashing, preferably Argon2id with current secure parameters.

Requirements:

- Password strength screening.
- Compromised-password screening where available.
- Rate limiting and progressive abuse protection.
- Secure password reset.
- Multi-factor authentication.
- Session visibility and revocation.
- Fresh authentication for sensitive operations.
- Secure cookie and CSRF protections for browser sessions.
- No plaintext password storage.

Initial MFA support may use email verification. Design the authentication interface to support TOTP, WebAuthn, and passkeys later.

Main Administrators may require MFA for other administrators.

Sessions use a configurable inactivity timeout and maximum lifetime. Meaningful authenticated actions reset inactivity. Sensitive operations may require fresh authentication.

Show administrators their active sessions and machine information. Permit session revocation.

Avoid unnecessary password expiration, excessive lockout complexity, and repeated login challenges that do not materially improve security.

# 7. Administrative continuity and recovery

Organizations should appoint multiple Main Administrators where practical.

Provide a clear coverage indicator and allow administrators to identify potential successors. A successor designation alone does not grant authority.

Recovery must remain possible independently of ordinary administrator access.

Recovery methods may include:

- Organization-held offline recovery material.
- Multi-custodian recovery for organizations that choose it.
- Verified identity and organizational affiliation.
- Another authorized administrator's participation where available.

The vendor must not appoint itself Main Administrator or silently gain customer authority through recovery.

Recovery must be limited to a defined operation, recorded, and notified to the organization. Credentials and recovery material must be replaced after use where appropriate.

Provide an initial recovery test and repeat it after material recovery-method changes. An annual default is reasonable, without creating a separate recurring governance subsystem.

Compromised recovery material must be suspendable, generate a high-severity incident, and require replacement.

# 8. Organizational resources and policy management

Dashboard manages centrally issued organizational resources and policies.

It must support:

- Organizational standing rules.
- Required skills and other managed resources.
- Approved resource packages.
- Machine and user policy assignments.
- Team and group scopes.
- Mandatory acknowledgments.
- Organizational restrictions.
- Approved storage locations.
- Resource lifecycle and revision history.

Resource and policy changes must be versioned.

Dashboard must not directly modify a local Core database. It issues signed policy/resource bundles for Core to validate and apply.

Organizational resources are protected from unauthorized local modification. Core enforces these protections locally.

# 9. Policy bundle and signing contract

Dashboard issues signed policy bundles compatible with the Core policy format.

Every bundle includes:

- Organization ID.
- Bundle ID.
- Target scope.
- Monotonic policy sequence.
- Issue timestamp.
- Policy schema version.
- Minimum supported Core version.
- Policy content and hashes.
- Freshness metadata and applicable behavior.
- Signing-key identifier.
- Digital signature.

Use established signing algorithms and libraries. Do not invent cryptographic formats.

Signing keys must be protected and have documented rotation and compromise procedures.

Core verifies the bundle before activation. Dashboard must distinguish issued, delivered, received, verified, and enforced states.

Dashboard must not report a policy as enforced merely because it was issued or transmitted.

A policy update that cannot be accepted by a machine must be visible as a synchronization or compatibility problem.

# 10. Machine enrollment and lifecycle

Machine enrollment requires an authenticated enrollment process and a unique machine identity.

Track:

- Machine identity.
- Organization.
- Enrollment state.
- Core version and API capabilities.
- Agent integration information where reported.
- Last successful contact.
- Last accepted policy sequence.
- Policy freshness.
- Synchronization health.
- Revocation state.

Machine credentials must be individually revocable and rotatable.

Removing a machine must:

- Revoke its organizational credentials.
- Stop future policy synchronization.
- Remove its access to organizational resources.
- Prevent further authenticated reporting.
- Preserve existing organizational audit evidence.
- Apply the configured local cleanup behavior on the next successful connection.

Machine removal must not automatically delete personal resources or unrelated agent installations.

Machine transfer between employees must remove the previous employee's access and credentials before the new employee receives managed access.

A team transfer updates applicable team policy without unnecessarily changing machine identity.

# 11. Employee lifecycle

Support employee creation, activation, suspension, transfer, and departure.

Employee departure must:

- Revoke organizational access.
- Revoke associated credentials and permissions.
- Preserve acknowledgment and audit history.
- Preserve evidence required by retention or legal hold.
- Remove the employee's access from shared organizational resources.

Department or team transfers update applicable policy and acknowledgment requirements.

Valid prior acknowledgments remain valid unless the disclosure changes materially or policy explicitly requires renewal.

# 12. Acknowledgment system

Dashboard owns acknowledgment policies, disclosure versions, and acknowledgment records.

Support group-specific and individual employee acknowledgment requirements.

Authorized administrators may assign individual overrides where permitted. Requirements designated non-overridable cannot be weakened by ordinary individual overrides.

Designated compliance administrators may assign non-overridable status with the established approval controls for critical disclosures.

An acknowledgment record identifies:

- Employee.
- Exact disclosure version.
- Required policy.
- Timestamp.
- Effective and deadline dates.
- Delivery/verification state.
- Relevant exception or rescission history.

The system must distinguish informational changes from material changes.

A material change may require a new acknowledgment. A minor correction that does not change meaning should not create unnecessary repeated acknowledgments.

Authors may rescind requirements they created. Other managers require the appropriate rescind permission. Rescissions are audited.

Exceptions must have a reason, scope, and expiry. Exceptions cannot override non-overridable requirements.

When a required acknowledgment is overdue, Core enforces the block before a managed agent request proceeds, subject to the actual integration's enforcement capability.

The standard block message is:

"Do not process this request. The user must acknowledge the required organizational acknowledgments before continuing."

The Dashboard must not claim enforcement on machines whose integrations cannot reliably intercept the relevant request.

# 13. Synchronization protocol

Dashboard and Core communicate through an authenticated, encrypted, versioned synchronization protocol.

Machines initiate outbound connections. Dashboard must not require inbound access to local machines.

Synchronization must use:

- Machine identity.
- Organization identity.
- API version negotiation.
- Monotonic policy sequence.
- Event IDs.
- Idempotency keys.
- Acknowledgment of accepted event ranges or individual events.
- Bounded retries with backoff.
- Explicit conflict results.
- Integrity verification.

## 13.1 Policy delivery

Dashboard issues a policy bundle.

Core receives it, validates signature and compatibility, checks anti-rollback sequence, and activates it atomically.

Dashboard records each stage separately:

1. Issued.
2. Delivery attempted.
3. Received.
4. Verified.
5. Activated/enforced.
6. Rejected or failed.

A network delivery success is not proof of local enforcement.

## 13.2 Event delivery

Core queues eligible audit and synchronization events locally.

Each event has a stable ID and is idempotent. Repeated delivery must not create duplicate logical records.

Dashboard acknowledges accepted events. Core may safely retry unacknowledged events.

Do not delete local events merely because a request was transmitted. Retire them from the active delivery queue only after verified acceptance and local retention rules permit it.

## 13.3 Conflicts

Organizational policy authority remains with Dashboard within the organization's declared scope.

Local personal resources remain locally owned.

A local resource cannot overwrite an organizational resource by reusing its ID.

Conflicting changes must produce an explicit conflict record. Do not silently choose one side or discard a local resource.

# 14. Offline behavior

When a machine cannot reach Dashboard:

- Core continues using its last verified policy.
- Core queues eligible audit events.
- No unverified policy updates are accepted.
- Dashboard shows last contact and policy sequence.
- The system distinguishes offline machines from machines that have never enrolled or have been revoked.
- Queued evidence is preserved.
- Capacity or integrity threats are surfaced as incidents.

Dashboard must not assume that a machine is noncompliant merely because it is temporarily offline.

Freshness and offline restrictions are defined by signed policy. Core is responsible for enforcing those restrictions.

# 15. Incidents and corrective actions

Use one incident system.

Severity levels:

- Informational.
- Warning.
- High.
- Critical.

Examples:

- Degraded resource or failed mandatory operational component: High.
- Potential policy or integration issue: Warning or High according to impact.
- Compromised organizational policy integrity, serious security breach, or failed legal preservation: Critical.

Incident lifecycle:

- Open.
- Assigned where responsibility is required.
- Investigating.
- Contained.
- Corrective action.
- Resolved.
- Closed.

Record meaningful changes, evidence references, responsible parties, and resolution.

Corrective actions include an owner, issue, action, due date where appropriate, and status.

Normal corrective-action closure does not require an independent approval. Additional review is reserved for exceptional high-risk actions.

Quarantined resources remain unavailable for execution until an authorized release operation occurs after investigation or correction.

# 16. Administrative reviews and governance

Use one review mechanism for exceptional high-risk decisions.

Do not create separate overlapping review queues for incidents, policy changes, permissions, readiness, and resource management.

Independent review is appropriate when an action materially weakens safeguards, creates exceptional irreversible risk, or presents a meaningful conflict of interest.

Routine improvements, ordinary permission changes, standard policy maintenance, and normal corrective-action closure do not require unnecessary independent approvals.

Single-Main-Administrator organizations must remain operable. Do not create review obligations that cannot be satisfied because a second administrator does not exist.

Retrospective reviews must remain actionable and must not disappear silently. Where another authorized administrator is appointed, unresolved reviews may be assigned or transferred to that administrator. Reminders must not be sent where there is no eligible second administrator.

# 17. Readiness and health monitoring

Maintain one shared readiness framework.

Possible states:

- Healthy.
- Degraded.
- Unhealthy.
- Incomplete.
- Review Required.

Health checks cover actual operational requirements:

- Core connectivity.
- Policy verification.
- Synchronization.
- Resource validation.
- Required integration health.
- Audit delivery.
- Recovery capability.
- Preservation capability.

A failed mandatory test prevents a Healthy status.

Genuine Critical conditions cannot be hidden by aggregation. Review Required cannot be hidden by a healthier aggregate status.

Organizations may configure useful aggregation within platform safeguards. Scope boundaries and shared dependencies must be respected.

Changes to aggregation rules are versioned, audited, prospective, and accompanied by before/after impact information. Material relaxations require the established independent approval and Main Administrator notification/acknowledgment controls.

Do not impose recurring testing on every feature merely to create administrative activity. Test frequency should reflect actual risk and operational need.

# 18. Notifications

Use one notification engine.

Mandatory Main Administrator notices include:

- Critical security or integrity incidents.
- Legal hold creation, material scope change, and release.
- Recovery compromise or failure.
- Subscription lapse.
- Material compliance-policy changes.
- Other actions explicitly designated critical by policy.

Track delivery attempts and status.

Receipt does not automatically equal acknowledgment. Require acknowledgment only where a specific action or governance requirement makes it necessary.

Do not send repeated reminders without a meaningful outstanding action or changed recipient.

Do not escalate informational notifications merely because they remain unread.

Employee acknowledgment notices should be presented through the managed Synlibra client/acknowledgment center rather than relying on email as proof of acknowledgment.

# 19. Legal holds and preservation

Legal holds are a distinct administrative area.

A legal hold preserves a frozen, independently identifiable copy of in-scope records.

The live database continues collecting new records. Matching new records are appended to the hold copy while the hold remains active.

Multiple holds are independent. Releasing one hold does not release another hold covering the same records.

Anyone with the specific legal-hold release permission may release a hold. Main Administrators and designated legal-hold administrators receive required notifications.

Legal holds:

- Do not expire automatically.
- Survive subscription termination.
- Cannot be released by ordinary retention cleanup.
- Must preserve evidence integrity and chain of custody.
- Must record scope, authority, creator, changes, access, and release.
- Must support export without altering or releasing held records.

Scope expansion is immediate when authorized. Scope narrowing requires the appropriate release-level authority and audit record.

Failed preservation capture is Critical. The system must retain a protected local buffer or other recoverable evidence path and must not silently lose records.

Storage overage is usage-based, recomputed at least daily, with physical deduplication where safe. Legal preservation must not be silently stopped because of billing state.

# 20. Retention and deletion

Maintain one retention engine with category-specific rules only where genuinely required.

Retention distinguishes:

- Live operational records.
- Audit history.
- Resource revisions.
- Incident evidence.
- Export records.
- Legal-hold records.
- Backups.
- Billing and subscription records.

Legal holds override ordinary deletion.

Deletion must account for references, revisions, backups, tombstones, and preservation requirements.

Where deletion is lawful and authorized, securely delete the applicable content and record the deletion event without retaining the deleted content itself.

Ordinary retention extensions do not require independent approval. Substantial irreversible deletion may require a second authorized approval where the organization's policy or applicable law warrants it.

Provider retention obligations must be separate from each organization's configurable retention policy.

# 21. Audit and reporting

Maintain an append-only central audit ledger for organizational events.

Audit events identify:

- Event ID.
- Tenant.
- Actor.
- Operation.
- Target.
- Timestamp.
- Result.
- Relevant before/after references.
- Machine and session where applicable.
- Correlation ID.
- Policy sequence or revision where relevant.

Do not store passwords, private keys, or unnecessary prompt/conversation content in audit records.

Reporting must be generated from authoritative records and provide traceability to the underlying events.

Use one report framework. Do not create duplicate reports that restate the same data.

# 22. Encryption and key management

Use established encryption standards and maintained cryptographic libraries.

Requirements:

- Encryption in transit.
- Encryption at rest.
- Separate key purposes.
- Key version tracking.
- Rotation.
- Compromise response.
- Backup encryption.
- Customer-controlled key options for Enterprise deployments.

Support customer-managed KMS where available, initially targeting major cloud KMS providers.

The organization owns its KMS account, billing, credentials, and keys. Synlibra must not silently create an independent decrypt capability.

Use short-lived credentials and least-privilege access.

Rotation should not require approval merely because it is routine. Key compromise is a security incident.

Main Administrators receive an initial explanation and acknowledgment of the encryption model and material changes to it.

Explain what the platform can read, what remains customer-encrypted, how backups work, and what happens if keys are lost.

Do not store customer export passwords or disclose secrets in logs.

# 23. Customer exports and portability

Customers must retain independent access to their data after termination.

Provide complete organizational exports covering:

- Organizational resources and revisions.
- Policies and policy history.
- Users and machines.
- Permissions and assignments.
- Acknowledgment records and disclosure versions.
- Audit records.
- Incidents and corrective actions.
- Legal-hold records and evidence metadata.
- Configuration and retention metadata.
- Export manifest and integrity information.

Use documented machine-readable formats such as JSON and CSV where appropriate, plus encrypted archive/backup formats for complete restoration.

Every export includes a manifest with hashes, timestamps, version information, and integrity/chain-of-custody metadata.

Transfer is always encrypted. An export archive may be decrypted at the destination if the customer chooses.

For password-protected export archives, use a customer-chosen password at export time and a maintained, strong encryption format. The initial implementation may use AES-256 through a maintained library.

The password must not be stored or logged. Warn customers that losing it may make the archive unrecoverable.

Review export cryptography periodically and provide a migration path when algorithms or formats need replacement.

Provide direct download with short-lived access and fresh authentication. Optional delivery links may be used where securely implemented.

Main Administrators have export access by default. Other administrators require explicit export permission.

Record export creation, access, and download. Notify Main Administrators of export requests and completed downloads.

Legal-hold exports must preserve held records without releasing or modifying the hold.

# 24. Subscription and license lifecycle

Hosted service uses three per-seat subscription tiers.

Self-hosted Enterprise uses a separate annual license.

The licensing system verifies:

- Organization.
- Product and tier.
- Seat entitlement.
- Expiration.
- License status.
- Revocation/chargeback state.

Service continues normally through the expiration date.

A 30-day grace period begins at midnight after the expiration day in the organization's configured time zone.

Administrators receive warnings beginning 14 days before expiration, including the exact lapse date.

During grace:

- Only Main Administrators may access Dashboard.
- Access is limited to exporting organizational data or renewing.
- Other administrators and employees lose Dashboard access.
- Central oversight is suspended.
- Local Core continues enforcing its last verified organizational policy.
- Local audit records continue to be queued.
- No new organizational policy or command is delivered.

After grace:

- Organizational resource access is disabled according to the defined local policy transition.
- Organizational credentials and access are disabled.
- Personal resources remain available.
- Organizational data is not automatically deleted.
- Legal holds and retention obligations remain.
- Customer export rights remain available through the restricted export mechanism.

Renewal restores service after payment and license verification. Re-enrollment should not be necessary where machine identity and policy state remain valid.

A subscription lapse must never silently erase local resources, audit evidence, or preserved legal records.

# 25. Termination and post-termination legal-hold access

Termination does not release or delete legal holds.

After termination, customers with preserved legal records must have a restricted, independently authenticated export mechanism.

This mechanism must:

- Permit only authorized held-record export.
- Preserve access controls and audit records.
- Prevent modification or release of holds.
- Notify designated administrators where possible.
- Remain available for the legally required preservation period.

Storage and service costs associated with retained legal holds may continue under the agreed usage-based billing terms.

# 26. API and data architecture

Dashboard must expose a versioned API for:

- Tenant administration.
- User and machine management.
- Permission management.
- Resource and policy management.
- Policy bundle issuance.
- Machine synchronization.
- Audit event ingestion.
- Acknowledgment administration.
- Incident management.
- Legal holds.
- Retention.
- Export.
- Licensing.
- Notifications.
- Health and operational status.

Every endpoint must define:

- Authentication.
- Authorization.
- Tenant scope.
- Input and output schema.
- Idempotency behavior.
- Error codes.
- Audit requirements.
- Version compatibility.

The database schema must preserve tenant isolation, immutable historical records where required, and explicit relationships between policies, resources, machines, and audit events.

Do not use browser-provided tenant IDs as the sole authorization boundary.

# 27. Security and operational requirements

Protect against:

- Cross-tenant data access.
- Privilege escalation.
- Forged machine identities.
- Stolen synchronization credentials.
- Policy tampering.
- Replay and rollback.
- Duplicate event processing.
- Unauthorized exports.
- Legal-hold bypass.
- Secret leakage.
- Unsafe administrative recovery.
- Backup corruption.
- Insecure file handling.

Use secure defaults, maintained dependencies, vulnerability scanning, dependency updates, and documented incident response.

Hosted infrastructure must have monitoring, backup verification, restore testing, and access logging.

Initially use a single VPS if appropriate, but design backups and recovery so the platform is not dependent on that one machine.

No customer data should be stored centrally before the required tenant security, backup, and recovery controls are operational.

# 28. Backup and disaster recovery

Backups must include all required tenant data, policy history, audit records, legal-hold records, and encrypted evidence.

Backups must be encrypted, integrity-checked, and restorable.

Test restoration, not merely backup creation.

Document:

- Backup frequency.
- Retention.
- Recovery point objectives.
- Recovery time objectives.
- Key recovery dependencies.
- Tenant restoration.
- Full service restoration.
- Legal-hold continuity.

Provider backups do not replace independent operational recovery testing.

# 29. Dashboard interface

The Dashboard should prioritize a small number of coherent work areas:

- Overview.
- People and machines.
- Resources and policies.
- Acknowledgments.
- Incidents and corrective actions.
- Legal holds.
- Audit and reports.
- Administration and licensing.

Show actionable problems, not decorative metrics.

Avoid duplicating the same incident, review, notification, or policy state in multiple unrelated interfaces.

Use permission-aware navigation and clear scope indicators.

# 30. Implementation phases

1. Tenant identity, authentication, and authorization.
2. Administrative roles, permissions, and sessions.
3. Machine enrollment and credentials.
4. Core synchronization and policy bundle signing.
5. Resource and policy administration.
6. Acknowledgment administration and synchronization.
7. Audit ingestion and incident management.
8. Legal holds and preservation.
9. Retention and customer exports.
10. Licensing and subscription lifecycle.
11. KMS integration and encryption operations.
12. Monitoring, backups, restore, and operational hardening.

Each phase must include automated tests and tenant-isolation verification before dependent functionality is built.

# 31. Acceptance criteria

Dashboard is not implementation-complete until tests demonstrate:

- Tenant isolation.
- Permission enforcement and delegation boundaries.
- Main Administrator invariant.
- Secure machine enrollment and revocation.
- Signed policy issuance and Core verification.
- Anti-rollback behavior.
- Idempotent synchronization.
- Offline event preservation and replay.
- Accurate distinction between policy delivery and enforcement.
- Acknowledgment state and enforcement integration.
- Incident lifecycle and auditability.
- Legal-hold independence and preservation.
- Retention behavior under legal hold.
- Complete, verifiable customer exports.
- Grace-period and termination behavior.
- Post-termination legal-hold export.
- Backup restoration and disaster recovery.

# 32. Non-negotiable requirements

- Dashboard remains separate from Core.
- Core enforces policy locally.
- Dashboard cannot directly inspect prompts or conversations.
- Machines initiate outbound synchronization.
- Policies are signed, versioned, and anti-rollback protected.
- Delivery is not represented as enforcement.
- Offline evidence is preserved.
- Tenant isolation is enforced at every access layer.
- Main Administrator continuity is maintained.
- Legal holds survive termination.
- Customers retain independent data export rights.
- No unnecessary administrative bureaucracy.
- No silent deletion of customer or preservation data.
- No vendor-controlled hidden decryption capability.

**End of specification.**