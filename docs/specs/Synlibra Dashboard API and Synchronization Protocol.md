# Synlibra Dashboard API and Synchronization Protocol

**Document:** Dashboard API and Synchronization Protocol  
**Version:** 1.0  
**API version:** 1  
**Status:** Implementation baseline  
**Applies to:** Synlibra Dashboard, Synlibra Core, organizational synchronization services  
**Related specifications:**
- Synlibra Core Product, Architecture and Technical Specification 2.0
- Synlibra Agent Integration Specification 2.0
- Synlibra Shared Resource Package Standard 1.0
- Synlibra Core API and Wire Protocol Specification 1.0

---

# 1. Purpose

This document defines the communication contract between Synlibra Dashboard and enrolled Synlibra Core installations.

It specifies:

- Machine enrollment.
- Machine identity.
- Authentication and credential management.
- Policy bundle creation and signing.
- Policy delivery and verification.
- Policy activation acknowledgments.
- Audit event synchronization.
- Machine health reporting.
- Revocation.
- Offline operation.
- Retry and conflict handling.
- Subscription enforcement.
- Data ownership and synchronization boundaries.
- Security and failure behavior.

The protocol is designed for outbound-initiated synchronization. An enrolled machine establishes a connection to Dashboard. Dashboard does not require inbound access to the machine.

# 2. Architectural authority

The system has two distinct authorities.

## 2.1 Synlibra Dashboard

Dashboard is authoritative for:

- Organizational identity and membership.
- Organizational resources and policies.
- Organizational machine enrollment.
- Organizational user assignments.
- Organizational permissions.
- Policy issuance and signing.
- Subscription status.
- Central incidents and administrative records.
- Legal holds and central retention requirements.
- Central audit collection and administrative history.

## 2.2 Synlibra Core

Core is authoritative for:

- Local resource registry.
- Local resource revisions.
- Local resource storage.
- Local rule evaluation.
- Local enforcement.
- Local dependency resolution.
- Local permission enforcement.
- Local acknowledgment enforcement state.
- Local audit generation.
- Verification and activation of received organizational policy.

Dashboard cannot bypass Core's local enforcement.

Dashboard cannot directly inspect prompts, conversations, agent memory, arbitrary local files, or secret stores.

# 3. Synchronization principles

1. All machine synchronization is initiated by Core.
2. Dashboard authenticates every enrolled machine.
3. Every policy bundle is signed.
4. Core verifies policy bundles before activation.
5. Policy activation is atomic.
6. Policy sequence numbers cannot be rolled back.
7. Transmission does not mean receipt.
8. Receipt does not mean verification.
9. Verification does not mean activation.
10. Activation must be explicitly acknowledged.
11. Audit events remain locally durable until accepted by Dashboard.
12. Duplicate delivery and submission must be safe.
13. Offline operation follows the last verified policy and its freshness rules.
14. Revocation prevents future organizational synchronization and access.
15. Subscription expiration does not erase organizational data.
16. Synchronization does not expose private agent conversation content.

# 4. Transport

Dashboard synchronization uses HTTPS with TLS 1.3 as the initial minimum transport requirement.

TLS 1.2 may be supported only where an explicit compatibility requirement exists and the configuration uses an approved secure cipher suite.

All API requests must use:

- Authenticated TLS.
- Tenant-scoped authorization.
- Explicit API version.
- Request correlation ID.
- Idempotency key for mutating requests.
- Bounded request and response sizes.

Machine connections are outbound initiated.

Dashboard must not require:

- Public machine ports.
- Remote desktop access.
- Remote shell access.
- Direct access to local databases.
- General-purpose remote file access.

The initial protocol uses JSON over HTTPS. Large objects use authenticated bounded transfer operations.

# 5. API versioning

Initial API identifier:

`urn:synlibra:dashboard-sync:1`

Every request includes an API version.

Unsupported major versions are rejected.

Backward-compatible optional fields may be added without changing the major version.

Unknown mandatory capabilities must cause an explicit compatibility error.

Dashboard and Core versions are independent. API compatibility must not be inferred solely from application version numbers.

# 6. Common request envelope

Every request uses:

```json
{
  "api_version": 1,
  "request_id": "01900000-0000-7000-8000-000000000001",
  "idempotency_key": "01900000-0000-7000-8000-000000000002",
  "machine_id": "01900000-0000-7000-8000-000000000003",
  "tenant_id": "01900000-0000-7000-8000-000000000004",
  "timestamp": "2026-12-12T12:00:00Z",
  "operation": "sync.status",
  "payload": {}
}
```

The tenant and machine identifiers are claims, not authentication credentials.

Dashboard must verify them against the authenticated machine credential.

# 7. Common response envelope

Successful response:

```json
{
  "api_version": 1,
  "request_id": "01900000-0000-7000-8000-000000000001",
  "status": "success",
  "result": {},
  "metadata": {
    "server_time": "2026-12-12T12:00:00Z"
  }
}
```

Error response:

```json
{
  "api_version": 1,
  "request_id": "01900000-0000-7000-8000-000000000001",
  "status": "error",
  "error": {
    "code": "SYNC_MACHINE_REVOKED",
    "message": "The enrolled machine is no longer authorized.",
    "retryable": false,
    "details": {}
  }
}
```

Errors must not reveal credentials, private signing material, or information about another tenant.

# 8. Machine enrollment

## 8.1 Enrollment purpose

Enrollment establishes a trusted organizational relationship between a local Core installation and a Dashboard tenant.

Enrollment must be explicitly authorized by the organization.

A machine must not become enrolled merely because an agent integration or user installs Synlibra.

## 8.2 Enrollment process

1. An authorized administrator creates an enrollment invitation.
2. Dashboard generates a single-use enrollment token.
3. The token has a defined expiration.
4. The intended machine receives the invitation through an approved secure process.
5. Core generates or retrieves its machine identity and creates a machine-specific cryptographic key pair.
6. Core submits the enrollment request over HTTPS.
7. Dashboard verifies the invitation, tenant, machine identity, and authorization.
8. Dashboard creates the enrollment record.
9. Dashboard issues machine credentials and its current organizational policy bundle.
10. Core verifies the signed policy.
11. Core activates the policy atomically.
12. Core acknowledges activation.
13. Dashboard records the machine as enrolled and synchronized.

A machine must not be considered fully policy-ready until the initial required policy has been verified and activated.

## 8.3 Enrollment invitation

An invitation contains:

- Invitation ID.
- Tenant ID.
- Expiration timestamp.
- Permitted enrollment scope.
- Intended machine or enrollment group, where applicable.
- Maximum permitted uses.
- Issuing administrator.
- Single-use token or equivalent secure credential.

Enrollment tokens must be stored hashed where practical and must never appear in ordinary logs.

## 8.4 Machine identity

Each enrolled machine has a stable machine ID.

Machine identity is independent of:

- Current employee.
- Current team.
- Current machine name.
- Current network address.
- Current operating-system user.

Reinstalling Core must not automatically create a new organizational identity if an approved recovery or re-enrollment process can safely restore the existing identity.

A copied machine credential must not permit two independent machines to impersonate the same enrolled installation.

## 8.5 Machine key storage

Machine private keys must be protected using operating-system security facilities where available.

Examples include:

- Windows DPAPI or an appropriate protected key store.
- Linux protected file permissions and available system key services.
- macOS Keychain.

Private keys must not be included in ordinary exports, audit events, or backups intended for general organizational data exchange.

# 9. Machine record

Dashboard maintains an enrollment record containing:

- Machine ID.
- Tenant ID.
- Machine display name.
- Operating system and version.
- Core version.
- Enrollment time.
- Enrollment status.
- Assigned employee, if any.
- Assigned team, if any.
- Policy sequence last issued.
- Policy sequence last received.
- Policy sequence last verified.
- Policy sequence last activated.
- Last successful synchronization.
- Last audit upload.
- Last reported health state.
- Credential status.
- Revocation status.
- Relevant incidents.

Machine records must distinguish last contact from last successful policy activation.

A recent connection does not establish that a machine is enforcing the current policy.

# 10. Authentication

Every enrolled machine authenticates using its machine-specific credential.

The initial implementation should use short-lived signed access tokens backed by a machine-specific asymmetric key.

The machine proves possession of its private key through a challenge or signed client assertion.

Access tokens must:

- Be short-lived.
- Be audience restricted.
- Be tenant restricted.
- Identify the machine.
- Identify permitted operations.
- Have explicit expiration.
- Be revocable.

Refresh or credential renewal requires proof of possession of the enrolled machine key.

Credentials must not be shared between machines.

Dashboard must not accept a machine ID alone as proof of identity.

# 11. Synchronization session

Core initiates a synchronization session.

Operation:

`sync.begin`

Request:

```json
{
  "core_version": "2.0.0",
  "api_version": 1,
  "machine_state": {
    "policy_sequence": 15,
    "policy_generation": 8,
    "change_sequence": 105,
    "pending_audit_events": 24,
    "last_successful_sync": "2026-12-12T11:00:00Z"
  },
  "capabilities": [
    "policy.verify",
    "policy.activate",
    "audit.upload",
    "machine.health"
  ]
}
```

Dashboard responds with:

```json
{
  "session_id": "01900000-0000-7000-8000-000000000010",
  "server_time": "2026-12-12T12:00:00Z",
  "subscription_state": "active",
  "machine_state": "enrolled",
  "actions": [
    "check_policy",
    "upload_audit",
    "report_health"
  ],
  "policy": {
    "latest_sequence": 16,
    "minimum_core_version": "2.0.0",
    "update_available": true
  },
  "limits": {
    "max_batch_events": 500,
    "max_payload_bytes": 5242880
  }
}
```

The session is tenant and machine bound.

A session cannot be reused by another machine.

# 12. Policy bundle

## 12.1 Purpose

A policy bundle is the signed, versioned representation of organizational instructions and restrictions that Core must enforce locally.

Dashboard creates and signs bundles.

Core verifies and activates them.

Policy bundles must be self-contained enough to verify and apply without retrieving undocumented external state.

## 12.2 Bundle schema

Initial structure:

```json
{
  "format": "synlibra-policy-bundle",
  "format_version": "1.0",
  "policy_bundle_id": "01900000-0000-7000-8000-000000000020",
  "tenant_id": "01900000-0000-7000-8000-000000000004",
  "sequence": 16,
  "previous_sequence": 15,
  "issued_at": "2026-12-12T12:00:00Z",
  "not_before": "2026-12-12T12:00:00Z",
  "expires_at": null,
  "minimum_core_version": "2.0.0",
  "signing_key_id": "org-policy-key-001",
  "scope": {
    "machine_ids": [],
    "team_ids": [],
    "employee_ids": []
  },
  "policy": {
    "mandatory_resources": [],
    "resource_restrictions": [],
    "acknowledgment_requirements": [],
    "storage_restrictions": [],
    "client_restrictions": [],
    "enforcement_settings": {},
    "freshness": {
      "maximum_offline_duration_seconds": 604800,
      "behavior_after_expiration": "policy_defined"
    }
  },
  "resource_payloads": [],
  "integrity": {
    "algorithm": "sha256",
    "digest": "REPLACE_WITH_64_HEX_CHARACTERS"
  }
}
```

The production schema must formally define every field and permitted value.

## 12.3 Sequence rules

Each tenant has a monotonically increasing policy sequence.

Core records the highest accepted sequence.

A bundle with a sequence lower than or equal to the last accepted sequence must be rejected unless it is an exact idempotent retransmission of the same bundle already recorded.

A bundle must identify the preceding sequence.

Core must reject unexpected gaps unless the protocol explicitly authorizes a verified full-state replacement.

A full-state replacement still cannot reduce the monotonic sequence.

## 12.4 Scope

Policy scope may identify:

- Entire organization.
- Team.
- Employee.
- Machine.
- Explicit combinations of these.

Core evaluates applicable policy according to the documented authority and scope rules.

A machine must not apply a policy intended for another machine, employee, or tenant.

## 12.5 Signing

The policy bundle is signed using an organization-controlled signing identity.

Initial signature algorithm:

- Ed25519.

The signature covers the canonicalized policy bundle and all declared resource hashes.

Use RFC 8785 JSON Canonicalization Scheme for JSON canonicalization.

The digest is SHA-256 over the canonicalized bundle with the digest field omitted.

The signature payload includes the digest.

The signature is stored separately from the policy payload.

Core verifies:

- Signature validity.
- Signer authorization.
- Key status.
- Tenant identity.
- Bundle integrity.
- Sequence.
- Scope.
- Compatibility.
- Effective time.
- Expiration and freshness constraints.

A valid cryptographic signature from an unauthorized or revoked key does not establish policy authority.

## 12.6 Key rotation

Signing key rotation must support an overlap period.

A replacement key must be authorized by an existing trusted signing authority or an independently configured recovery authority.

Core must receive and verify the replacement trust information before accepting policies signed exclusively by the replacement key.

Emergency key revocation must be distributable through an independently verifiable trust-update mechanism.

Compromise of the primary signing key requires a documented recovery process that does not depend solely on that compromised key.

## 12.7 Policy activation

Core uses these stages:

1. Received.
2. Integrity verified.
3. Signature verified.
4. Scope verified.
5. Compatibility verified.
6. Policy validated.
7. Activation prepared.
8. Activated.
9. Acknowledged to Dashboard.

Activation must be atomic.

A failed activation leaves the previously active policy intact unless that policy is independently unsafe or no longer valid under its own freshness rules.

Core must never report a bundle as activated merely because it was downloaded.

# 13. Policy delivery

Operation:

`policy.fetch`

Dashboard returns:

- Bundle ID.
- Sequence.
- Content digest.
- Signature.
- Download location or bounded response content.
- Required compatibility.
- Expiration or freshness metadata.

Large policy bundles may use a separately authenticated download endpoint.

Download URLs must be short-lived and machine-bound.

The machine must verify the bundle independently of the download transport.

A successful download is recorded as delivered, not activated.

# 14. Policy acknowledgment

Operation:

`policy.acknowledge`

Request:

```json
{
  "policy_bundle_id": "01900000-0000-7000-8000-000000000020",
  "sequence": 16,
  "digest": "REPLACE_WITH_64_HEX_CHARACTERS",
  "stage": "activated",
  "core_version": "2.0.0",
  "policy_generation": 9,
  "activated_at": "2026-12-12T12:05:00Z",
  "result": "success",
  "errors": []
}
```

Supported stages:

- `received`
- `verified`
- `activated`
- `rejected`

Dashboard stores the latest valid state and relevant transition history.

A policy may be marked successfully enforced only after Core acknowledges activation.

A rejected policy must include a stable error code and useful diagnostic information.

Dashboard must not automatically assume that an issued policy is active.

# 15. Audit synchronization

## 15.1 Direction

Core generates local audit events.

Core uploads those events to Dashboard.

Dashboard validates and durably accepts them.

Dashboard does not directly retrieve local audit databases.

## 15.2 Event envelope

```json
{
  "event_id": "01900000-0000-7000-8000-000000000030",
  "tenant_id": "01900000-0000-7000-8000-000000000004",
  "machine_id": "01900000-0000-7000-8000-000000000003",
  "sequence": 106,
  "event_type": "policy_activated",
  "occurred_at": "2026-12-12T12:05:00Z",
  "recorded_at": "2026-12-12T12:05:00Z",
  "policy_sequence": 16,
  "correlation_id": "01900000-0000-7000-8000-000000000031",
  "actor": {
    "type": "system",
    "id": "synlibra-core"
  },
  "target": {
    "type": "policy_bundle",
    "id": "01900000-0000-7000-8000-000000000020"
  },
  "result": "success",
  "details": {}
}
```

## 15.3 Upload operation

Operation:

`audit.upload`

Request:

```json
{
  "batch_id": "01900000-0000-7000-8000-000000000032",
  "first_sequence": 101,
  "last_sequence": 150,
  "events": []
}
```

Dashboard validates:

- Machine authentication.
- Tenant identity.
- Event schema.
- Event IDs.
- Sequence continuity.
- Duplicate submissions.
- Permitted event types.
- Payload size.

## 15.4 Acknowledgment

Dashboard returns:

```json
{
  "batch_id": "01900000-0000-7000-8000-000000000032",
  "accepted_event_ids": [],
  "rejected_events": [],
  "highest_contiguous_sequence": 150,
  "durably_stored": true
}
```

Core may remove or compact locally queued upload records only after receiving an acknowledgment that confirms durable acceptance.

Transmission alone does not authorize deletion.

Duplicate event IDs must be idempotent.

If Dashboard accepts only part of a batch, Core retains all unacknowledged events.

## 15.5 Privacy

Audit synchronization excludes by default:

- Prompts.
- Conversation transcripts.
- Private agent memory.
- Arbitrary local file contents.
- API keys.
- Passwords.
- Secret values.

Dashboard receives only the operational and compliance metadata required by the applicable organizational policy.

Any future collection of additional content must be a separate explicit capability with its own authorization and disclosure requirements.

# 16. Machine health reporting

Operation:

`machine.health.report`

Core may report:

- Core version.
- Operating system and version.
- Last successful policy activation.
- Current policy sequence.
- Current policy generation.
- Local database health.
- Resource storage health.
- Audit queue depth.
- Synchronization status.
- Enforcement capability status.
- Degraded resource state.
- Relevant integrity failures.

Health reports must not include prompts, conversations, secrets, or unrelated local activity.

Dashboard must distinguish:

- Healthy.
- Degraded.
- Unhealthy.
- Unknown.
- Offline.

A machine that has not communicated recently is not automatically healthy.

A missing health report must not be interpreted as proof of a specific failure cause.

# 17. Machine assignment and transfer

## 17.1 Employee assignment

A machine may be assigned to an employee.

Assignment changes are organizational policy changes and must be recorded.

## 17.2 Employee departure

When an employee leaves:

1. Dashboard revokes the employee's organizational access.
2. Dashboard removes or changes machine assignments.
3. Dashboard issues updated policy.
4. Core receives and verifies the new policy.
5. Core applies the new organizational state.
6. Dashboard records the resulting activation.

Organizational credentials must be revoked promptly.

Personal resources and unrelated local user data must not be deleted merely because an employee leaves.

## 17.3 Machine transfer

A machine transferred to another employee must not retain the previous employee's organizational access.

The old assignment must be revoked before the new assignment is treated as active.

The new assignment must receive and activate the correct policy.

## 17.4 Team transfer

A team transfer changes the machine's applicable team policy.

Machine identity remains unchanged.

Previously valid acknowledgments remain valid unless the relevant disclosure materially changes or the policy requires renewal.

# 18. Revocation

Dashboard must support revocation of:

- Machine enrollment.
- Machine credentials.
- Employee access.
- Signing keys.
- Enrollment invitations.
- Organizational policy authority.

Revocation must take effect centrally immediately.

A disconnected machine cannot receive a revocation that it has not yet synchronized. This limitation must be explicit.

When a machine reconnects:

1. It authenticates using its current credential.
2. Dashboard checks revocation state.
3. A revoked machine is denied normal synchronization.
4. Dashboard records the event.
5. Any permitted recovery or re-enrollment process is handled separately.

Core must not treat a failed synchronization as proof that its credentials remain valid.

# 19. Offline operation

## 19.1 General rule

Core continues using the last verified and activated organizational policy while offline, subject to the freshness rules contained in that policy.

Offline operation must be distinguishable from:

- Never enrolled.
- Revoked.
- Policy verification failure.
- Policy expiration.
- Dashboard unavailable.
- Credential expiration.

## 19.2 Freshness

Each signed policy defines its permitted offline duration and behavior after freshness expires.

The default maximum offline duration is seven days.

Organizations may configure a shorter or longer duration within platform safeguards.

A policy must not silently become indefinitely valid because Dashboard is unavailable.

## 19.3 After freshness expires

Core applies the policy's defined behavior.

Permitted behavior categories include:

- Continue with restrictions.
- Block selected organizationally controlled operations.
- Require reconnection before managed agent activity.
- Enter a restricted operational state.

The policy must define the behavior for mandatory enforcement.

Core must never silently claim that it is current when it cannot establish policy freshness.

## 19.4 Offline audit queue

Core retains audit events locally until Dashboard acknowledges durable acceptance.

The queue must be persistent and protected against accidental deletion.

Queue capacity limits must be explicit.

If capacity is approaching its limit, Core reports degraded synchronization state.

If capacity is exhausted, Core must not silently discard audit events. It applies the configured failure policy and records the incident locally.

## 19.5 Offline policy changes

Dashboard changes cannot reach an offline machine.

Core must not invent or locally accept a replacement organizational policy.

When connectivity returns, Core synchronizes and applies the newest valid policy.

# 20. Synchronization scheduling

The initial recommended schedule is:

- On Core startup.
- After a policy change notification where supported.
- After a relevant machine assignment change is detected locally.
- At least every 15 minutes while online.
- After network connectivity returns.
- Before a policy freshness deadline.
- When the audit queue approaches its configured capacity.

Dashboard may provide a suggested next synchronization interval.

Core retains control of its local schedule and must not generate excessive connection attempts.

Use exponential backoff with jitter after transient failures.

A successful connection must not trigger an unnecessary immediate repeat synchronization.

# 21. Retry and idempotency

Every mutating request has an idempotency key.

Examples include:

- Enrollment completion.
- Policy acknowledgment.
- Audit upload.
- Machine assignment acknowledgment.
- Credential renewal.

Repeating a completed operation with the same idempotency key must return the original result or an equivalent confirmed result.

Dashboard must not duplicate:

- Enrollment records.
- Audit events.
- Policy activations.
- Subscription transitions.
- Administrative actions.

Retries must use bounded exponential backoff.

Permanent authentication, authorization, revocation, schema, and signature failures must not be retried indefinitely.

# 22. Conflict handling

The protocol distinguishes:

- Duplicate request.
- Duplicate audit event.
- Missing audit sequence.
- Stale policy.
- Unexpected policy sequence.
- Machine assignment conflict.
- Credential revocation.
- Tenant mismatch.
- Version incompatibility.

Conflicts must return structured errors.

Dashboard and Core must not resolve identity, ownership, or policy conflicts through silent last-write-wins behavior.

A policy conflict must be resolved through a new authoritative policy bundle.

An audit sequence gap must be reconciled without deleting unacknowledged events.

# 23. Subscription state machine

Dashboard subscription state controls central service access.

The machine-facing synchronization protocol must reflect the current subscription state.

## 23.1 States

- `trial`
- `active`
- `grace`
- `suspended`
- `terminated`

The transition model:

```text
TRIAL
  |
  v
ACTIVE
  |
  | expiration reached
  v
GRACE
  |
  | renewed
  +----------> ACTIVE
  |
  | grace period ends
  v
SUSPENDED
  |
  | renewed or reinstated
  +----------> ACTIVE
  |
  | formal termination
  v
TERMINATED
```

Legal holds and mandatory retention obligations remain independently enforced across these states.

## 23.2 Expiration

Service remains fully operational through the subscription expiration date.

The 30-day grace period begins at midnight immediately following the expiration date, interpreted in the organization's configured timezone.

The expiration date and timezone must be stored explicitly.

Dashboard must calculate the transition using a consistent authoritative time source.

## 23.3 Warnings

All administrators receive expiration warnings beginning 14 days before expiration.

Warnings include the actual lapse date.

Warnings continue through the expiration period according to the notification policy.

## 23.4 Grace period

During the 30-day grace period:

- Only Main Administrators may access Dashboard.
- Main Administrators may export organizational data.
- Main Administrators may renew the subscription.
- Other administrators lose Dashboard access.
- Employees lose Dashboard access.
- Central organizational oversight is suspended.
- Local Synlibra Core continues enforcing its last verified organizational policy.
- Local audit events remain queued for later synchronization.
- No new organizational policies or commands are distributed.

Machine synchronization endpoints must enforce this restriction. They may expose only the minimum status or recovery operations required by the subscription state.

## 23.5 Suspension

After grace expires:

- Organizational Dashboard access remains suspended.
- Organizational synchronization credentials are disabled for ordinary operations.
- Organizational resources are not automatically deleted.
- Legal holds remain preserved.
- Retention obligations remain effective.
- Customer export and recovery access follows the applicable restricted process.
- Personal local resources remain unaffected.

## 23.6 Renewal

Renewal restores service when the subscription and tenant state are valid.

Existing machine identities may be reused if their credentials and policy state remain valid.

Re-enrollment must not be required merely because a subscription lapsed.

Core synchronizes the current policy and resumes audit uploads.

## 23.7 Termination

Termination does not automatically delete organizational resources or legal holds.

Legal-hold export remains available through an independently authenticated restricted process.

# 24. Dashboard administrative API

The administrative API is distinct from the machine synchronization API.

It requires human administrator authentication and authorization.

Initial endpoint groups:

| Endpoint group | Purpose |
|---|---|
| `/api/v1/tenants` | Organization management |
| `/api/v1/admins` | Administrator management |
| `/api/v1/employees` | Employee management |
| `/api/v1/teams` | Team management |
| `/api/v1/machines` | Machine enrollment and assignment |
| `/api/v1/resources` | Organizational resource management |
| `/api/v1/policies` | Policy authoring and issuance |
| `/api/v1/acknowledgments` | Acknowledgment management |
| `/api/v1/incidents` | Incident management |
| `/api/v1/audit` | Audit access |
| `/api/v1/legal-holds` | Legal-hold management |
| `/api/v1/subscription` | Subscription management |
| `/api/v1/exports` | Customer data export |
| `/api/v1/recovery` | Recovery operations |

Administrative endpoints must enforce the same permission and scope model defined by the Dashboard specification.

A machine credential must never authorize human administrative access.

# 25. Endpoint registry

Initial machine synchronization endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/sync/v1/enroll` | Complete enrollment |
| POST | `/sync/v1/session` | Begin synchronization |
| POST | `/sync/v1/heartbeat` | Report connectivity and state |
| GET | `/sync/v1/policy/latest` | Check for policy updates |
| GET | `/sync/v1/policy/{id}` | Retrieve policy bundle |
| POST | `/sync/v1/policy/acknowledge` | Report policy state |
| POST | `/sync/v1/audit/batch` | Upload audit events |
| POST | `/sync/v1/health` | Report machine health |
| POST | `/sync/v1/credentials/renew` | Renew machine credentials |
| POST | `/sync/v1/recovery/status` | Report recovery state |

All endpoints require appropriate machine authentication except the initial enrollment endpoint, which requires a valid enrollment invitation.

The initial enrollment endpoint must not expose tenant data or administrative information to unauthenticated callers.

# 26. Data ownership and synchronization boundaries

## 26.1 Dashboard-owned information

Dashboard owns organizational records, including:

- Tenant configuration.
- Administrator identities and permissions.
- Employee and team records.
- Machine enrollment records.
- Organizational resources and policies.
- Policy issuance history.
- Subscription state.
- Central audit records.
- Incidents.
- Legal holds.
- Central exports and retention metadata.

## 26.2 Core-owned information

Core owns:

- Local registry and revisions.
- Local resource content.
- Local permissions not superseded by organizational restrictions.
- Local retrieval state.
- Local rule evaluation.
- Local audit queue.
- Local machine execution state.
- Local caches.
- Local agent integration state.

## 26.3 Shared synchronized information

The following are exchanged:

- Organizational policy bundles.
- Organizational resource packages.
- Policy verification and activation acknowledgments.
- Machine health reports.
- Relevant local audit events.
- Machine synchronization state.
- Enrollment and revocation information.

Synchronization does not make Dashboard the owner of all local data.

# 27. Audit and administrative history

Dashboard records:

- Enrollment.
- Credential issuance and revocation.
- Policy creation and issuance.
- Policy receipt and activation.
- Policy rejection.
- Machine assignment changes.
- Employee departure.
- Team transfer.
- Subscription state transitions.
- Audit upload acceptance.
- Export operations.
- Recovery operations.
- Legal-hold operations.

Records must include authenticated actor, timestamp, action, target, outcome, and relevant correlation identifiers.

Dashboard must distinguish events generated by Core from actions generated by administrators.

An uploaded event must not be represented as a human administrator action unless the authenticated event identifies that actor.

# 28. Security requirements

- TLS-protected transport.
- Machine-specific credentials.
- Proof of private-key possession.
- Tenant isolation.
- Machine-specific authorization.
- Short-lived access tokens.
- Signing-key protection.
- Policy signature verification.
- Policy anti-rollback.
- Idempotent operations.
- Bounded payloads.
- Safe archive handling.
- Audit integrity.
- Credential revocation.
- No arbitrary remote execution.
- No remote filesystem browsing.
- No remote prompt or conversation inspection.
- No direct local database access.
- No secret material in logs.
- No silent loss of queued audit records.

# 29. Failure handling

The protocol must distinguish:

- Dashboard unavailable.
- Network unavailable.
- Authentication failure.
- Machine revoked.
- Tenant suspended.
- Subscription in grace.
- Subscription suspended.
- Policy signature invalid.
- Policy sequence invalid.
- Policy scope mismatch.
- Policy incompatible.
- Policy activation failed.
- Audit upload incomplete.
- Audit storage unavailable.
- Credential renewal failed.

Core must preserve its last verified policy and local audit records according to their applicable rules.

Dashboard must never claim policy activation without Core acknowledgment.

Core must never claim successful synchronization merely because an HTTP request returned successfully.

# 30. Error registry

Initial stable error codes:

| Code | Meaning |
|---|---|
| `SYNC_API_UNSUPPORTED` | Unsupported synchronization API |
| `SYNC_REQUEST_INVALID` | Invalid request |
| `SYNC_AUTH_FAILED` | Machine authentication failed |
| `SYNC_MACHINE_UNKNOWN` | Unknown machine |
| `SYNC_MACHINE_REVOKED` | Machine revoked |
| `SYNC_TENANT_MISMATCH` | Tenant mismatch |
| `SYNC_ENROLLMENT_INVALID` | Invalid enrollment |
| `SYNC_ENROLLMENT_EXPIRED` | Enrollment invitation expired |
| `SYNC_CREDENTIAL_EXPIRED` | Machine credential expired |
| `SYNC_CREDENTIAL_REVOKED` | Machine credential revoked |
| `SYNC_POLICY_NOT_FOUND` | Policy unavailable |
| `SYNC_POLICY_SIGNATURE_INVALID` | Invalid policy signature |
| `SYNC_POLICY_KEY_UNTRUSTED` | Signing key not trusted |
| `SYNC_POLICY_KEY_REVOKED` | Signing key revoked |
| `SYNC_POLICY_ROLLBACK` | Policy rollback attempt |
| `SYNC_POLICY_SEQUENCE_GAP` | Unexpected policy sequence |
| `SYNC_POLICY_SCOPE_INVALID` | Policy scope mismatch |
| `SYNC_POLICY_INCOMPATIBLE` | Core version incompatible |
| `SYNC_POLICY_ACTIVATION_FAILED` | Policy activation failed |
| `SYNC_AUDIT_INVALID` | Invalid audit event |
| `SYNC_AUDIT_SEQUENCE_GAP` | Audit sequence gap |
| `SYNC_AUDIT_BATCH_INVALID` | Invalid audit batch |
| `SYNC_SUBSCRIPTION_GRACE` | Subscription in grace period |
| `SYNC_SUBSCRIPTION_SUSPENDED` | Subscription suspended |
| `SYNC_SUBSCRIPTION_TERMINATED` | Subscription terminated |
| `SYNC_RATE_LIMITED` | Request rate limited |
| `SYNC_PAYLOAD_TOO_LARGE` | Payload exceeds limit |
| `SYNC_INTERNAL_ERROR` | Unexpected internal error |

Every error includes retryability and a request correlation ID.

# 31. Operational requirements

Dashboard must monitor:

- Successful synchronization rate.
- Policy delivery latency.
- Policy activation latency.
- Audit queue backlog.
- Audit acceptance failures.
- Machine authentication failures.
- Credential renewal failures.
- Signing-key health.
- Policy verification failures.
- Subscription transitions.
- Tenant-level degraded states.

A machine that repeatedly fails to synchronize must be identifiable without requiring access to its private local data.

Dashboard backups must preserve:

- Tenant records.
- Machine enrollment records.
- Policy bundles and signing metadata.
- Administrative records.
- Audit records.
- Subscription records.
- Legal-hold records.
- Retention metadata.
- Export records.

Recovery procedures must preserve legal holds and audit integrity.

# 32. Conformance tests

A conforming Dashboard implementation must test:

1. Valid machine enrollment.
2. Expired enrollment invitation.
3. Reused enrollment token.
4. Invalid machine identity.
5. Machine credential authentication.
6. Machine revocation.
7. Credential renewal.
8. Policy signing.
9. Invalid policy signature.
10. Revoked signing key.
11. Policy sequence rollback.
12. Policy sequence gap.
13. Policy scope mismatch.
14. Incompatible Core version.
15. Atomic policy activation.
16. Policy rejection acknowledgment.
17. Audit upload.
18. Duplicate audit event.
19. Partial audit batch acceptance.
20. Audit sequence gap.
21. Durable audit acknowledgment.
22. Offline operation.
23. Policy freshness expiration.
24. Reconnection after offline operation.
25. Subscription expiration.
26. Grace-period restrictions.
27. Renewal during grace.
28. Suspension after grace.
29. Legal-hold preservation during suspension.
30. Tenant isolation.
31. Machine-to-machine credential isolation.
32. Oversized payload rejection.
33. Retry and idempotency behavior.
34. Dashboard backup and recovery.

A conforming Core implementation must test:

1. Outbound-only synchronization.
2. Machine credential protection.
3. Policy signature verification.
4. Policy anti-rollback.
5. Policy scope verification.
6. Policy compatibility validation.
7. Atomic policy activation.
8. Accurate activation acknowledgment.
9. Offline policy enforcement.
10. Audit queue persistence.
11. Durable audit acknowledgment handling.
12. Machine revocation handling.
13. Subscription-state handling.
14. No silent policy downgrade.
15. No silent audit loss.
16. No unauthorized local data disclosure.

# 33. Implementation sequence

## Phase 1 — Identity and enrollment

- Machine identity.
- Enrollment invitations.
- Machine key generation.
- Authentication.
- Tenant binding.
- Credential lifecycle.

## Phase 2 — Policy distribution

- Policy schema.
- Signing.
- Key verification.
- Sequence management.
- Policy download.
- Core verification.
- Atomic activation.
- Activation acknowledgment.

## Phase 3 — Audit synchronization

- Local audit queue.
- Batch upload.
- Idempotency.
- Durable acknowledgment.
- Sequence reconciliation.
- Backlog health.

## Phase 4 — Machine management

- Machine assignment.
- Employee transfer.
- Team transfer.
- Machine revocation.
- Credential renewal.
- Health reporting.

## Phase 5 — Offline and subscription behavior

- Freshness enforcement.
- Offline policy operation.
- Subscription state machine.
- Grace-period restrictions.
- Suspension and renewal.
- Recovery and legal-hold preservation.

## Phase 6 — Operational hardening

- Tenant isolation testing.
- Key rotation.
- Failure injection.
- Backup and restore.
- Audit integrity verification.
- Security review.
- End-to-end synchronization tests.

# 34. Non-negotiable architectural rules

1. Core initiates synchronization.
2. Dashboard never directly accesses local Core databases.
3. Machine identity is cryptographically authenticated.
4. Every organizational policy is signed.
5. Core independently verifies every policy.
6. Policy activation is atomic.
7. Policy sequence numbers cannot move backward.
8. Delivery is not activation.
9. Audit records are not discarded before durable acknowledgment.
10. Offline behavior is explicit and policy controlled.
11. Revocation is enforced when the machine next receives authoritative state.
12. Subscription lapse does not automatically delete organizational data.
13. Legal holds survive suspension and termination.
14. Organizational and personal resources remain distinct.
15. Dashboard does not inspect agent conversations or arbitrary local files.
16. No remote execution or unrestricted machine access is introduced through synchronization.

**End of specification.**