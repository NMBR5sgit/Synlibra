# Synlibra Core API and Wire Protocol Specification

**Document:** Core API and Wire Protocol  
**Version:** 1.0  
**API version:** 1  
**Status:** Implementation baseline  
**Applies to:** Synlibra Core, agent integrations, trusted local clients, administrative clients  
**Related standards:** Synlibra Shared Resource Package Standard 1.0

---

# 1. Purpose

This document defines the formal interface through which external applications communicate with Synlibra Core.

It establishes:

- Transport mechanisms.
- Message framing.
- Protocol negotiation.
- Client authentication.
- Identity and authorization.
- Request and response schemas.
- Resource operations.
- Retrieval operations.
- Rule evaluation.
- Dependency resolution.
- Policy synchronization interfaces.
- Audit events.
- Error codes.
- Concurrency behavior.
- Caching and invalidation.
- Timeout and retry behavior.
- Security requirements.
- Conformance requirements.

The Core API is the only supported external interface to Synlibra's authoritative local resource registry and enforcement engine.

External applications must not directly manipulate the Core database.

# 2. Architectural authority

Synlibra Core is authoritative for:

- Resource identity.
- Resource revisions.
- Resource lifecycle.
- Resource retrieval.
- Rule matching.
- Resource dependencies.
- Local permissions.
- Organizational policy enforcement.
- Trust evaluation.
- Acknowledgment enforcement state.
- Local audit recording.
- Import and activation decisions.

Agent integrations are clients of Core.

They may translate host-specific events into Core API calls, but must not implement competing versions of Core's security, resource, permission, or policy logic.

Dashboard is a separate organizational service. It does not directly access the Core database. It communicates through the authenticated organizational synchronization mechanism.

# 3. Protocol architecture

The initial protocol uses request-response messaging over local authenticated IPC.

Supported transports:

| Operating system | Transport |
|---|---|
| Windows | Named pipes |
| Linux | Unix domain sockets |
| macOS | Unix domain sockets |

TCP is not enabled by default.

A future remote transport may be defined separately, but it must preserve the same authorization, authentication, message, and error semantics.

The protocol is transport-independent at the message level.

# 4. Protocol versioning

The initial protocol identifier is:

`urn:synlibra:core-api:1`

Every connection begins with protocol negotiation.

The client sends:

```json
{
  "protocol": "urn:synlibra:core-api:1",
  "client": {
    "name": "synlibra-agent-adapter",
    "version": "1.0.0"
  },
  "supported_api_versions": [1],
  "capabilities": [
    "resource.read",
    "resource.search",
    "rules.evaluate",
    "dependencies.resolve"
  ]
}
```

Core responds:

```json
{
  "protocol": "urn:synlibra:core-api:1",
  "server": {
    "name": "synlibra-core",
    "version": "2.0.0"
  },
  "selected_api_version": 1,
  "supported_api_versions": [1],
  "capabilities": [
    "resource.read",
    "resource.search",
    "rules.evaluate",
    "dependencies.resolve",
    "policy.status",
    "audit.submit"
  ],
  "limits": {
    "max_message_bytes": 1048576,
    "max_batch_items": 100,
    "request_timeout_ms": 30000
  }
}
```

If no mutually supported API version exists, Core rejects the connection.

An API version is a compatibility boundary. Additive optional fields may be introduced without changing the API major version. Changes that alter existing field meanings, security semantics, or required message behavior require a new major API version.

Unknown optional fields must be ignored safely. Unknown required capabilities must cause an explicit incompatibility response.

# 5. Message framing

Messages use UTF-8 JSON.

Each message is framed as:

1. Four-byte unsigned big-endian length.
2. Exactly that many bytes of UTF-8 JSON.

The length describes the JSON payload, not the prefix.

The receiver must reject:

- Zero-length messages.
- Messages exceeding negotiated limits.
- Invalid UTF-8.
- Invalid JSON.
- Truncated frames.
- Invalid message structures.

The receiver must not attempt to recover a malformed message by interpreting subsequent bytes as a new request.

The default maximum message size is 1 MiB.

Larger payloads must use explicit streaming or content-transfer operations in a future protocol extension. The initial API must not transfer arbitrarily large resource content inside ordinary request messages.

# 6. Common message envelope

Every API request uses this envelope:

```json
{
  "api_version": 1,
  "request_id": "01900000-0000-7000-8000-000000000001",
  "operation": "resource.get",
  "timestamp": "2026-12-12T12:00:00Z",
  "client": {
    "instance_id": "01900000-0000-7000-8000-000000000002"
  },
  "parameters": {}
}
```

Fields:

| Field | Required | Description |
|---|---|---|
| api_version | Yes | Negotiated API version |
| request_id | Yes | Unique request identifier |
| operation | Yes | Registered operation name |
| timestamp | Yes | UTC request creation time |
| client.instance_id | Yes | Authenticated client instance |
| parameters | Yes | Operation-specific parameters |

The client identity in the envelope is a claimed identifier. Core must verify it against the authenticated IPC peer and registered client credentials. A client cannot authenticate itself merely by supplying an ID.

# 7. Common response envelope

Successful response:

```json
{
  "api_version": 1,
  "request_id": "01900000-0000-7000-8000-000000000001",
  "status": "success",
  "result": {},
  "metadata": {
    "server_time": "2026-12-12T12:00:00Z",
    "change_sequence": 105,
    "policy_generation": 8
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
    "code": "CORE_PERMISSION_DENIED",
    "message": "The requested operation is not permitted.",
    "retryable": false,
    "details": {}
  }
}
```

The response must contain the original request ID whenever the request could be parsed.

Error details must not expose secrets, internal credentials, private file paths, or sensitive implementation information.

# 8. Authentication and client registration

## 8.1 Local operating-system authentication

Core authenticates local clients using operating-system facilities.

Windows:
- Named-pipe peer identity.
- Windows security descriptors.
- User and service identity verification.
- Restriction against unauthorized pipe access.

Linux and macOS:
- Unix domain socket peer credentials where supported.
- Socket ownership and permissions.
- User and group identity verification.

Authentication must establish the actual local operating-system principal.

## 8.2 Registered client identity

Every client instance must be registered with Core.

Registration includes:

- Client instance ID.
- Application name.
- Application version.
- Operating-system identity.
- Installation identity.
- Declared integration type.
- Granted capabilities.
- Registration status.

Client registration does not grant unrestricted access.

Core independently checks permissions for each operation.

## 8.3 Client revocation

A registered client may be disabled or revoked.

Revocation takes effect immediately for subsequent authorization checks.

Existing sessions must not continue using revoked authority.

## 8.4 Authentication failure

Core rejects unauthenticated or unregistered clients.

An adapter must not fall back to direct database access, unrestricted filesystem access, or another unapproved interface when authentication fails.

# 9. Principal and authorization model

Core evaluates permissions against:

- Authenticated operating-system principal.
- Registered application.
- Client instance.
- User identity.
- Machine identity.
- Organizational identity, if enrolled.
- Resource ownership.
- Resource scope.
- Applicable organizational policy.

The effective permission is determined by the intersection of applicable grants and restrictions.

Explicit denials and mandatory organizational restrictions take precedence over grants.

A client cannot elevate its authority by changing fields in a request.

## 9.1 Capability categories

Initial capabilities:

| Capability | Purpose |
|---|---|
| `core.health` | Read service health |
| `client.identity.read` | Read own registered identity |
| `resource.read` | Read permitted resources |
| `resource.search` | Search permitted resources |
| `resource.create` | Create resources |
| `resource.update` | Create new resource revisions |
| `resource.archive` | Archive permitted resources |
| `resource.restore` | Restore permitted resources |
| `resource.delete` | Tombstone permitted resources |
| `resource.import` | Import validated packages |
| `resource.export` | Export permitted resources |
| `rules.evaluate` | Evaluate applicable rules |
| `dependencies.resolve` | Resolve dependencies |
| `policy.status` | Read effective policy status |
| `acknowledgment.status` | Read applicable acknowledgment status |
| `acknowledgment.submit` | Submit acknowledgment |
| `audit.submit` | Submit permitted client audit events |
| `audit.read` | Read permitted audit records |
| `maintenance.backup` | Request authorized backup |
| `maintenance.restore` | Request authorized restoration |

Capabilities are necessary but not sufficient. Resource-level and scope-level authorization is also required.

# 10. API operation groups

The initial API provides the following operation namespaces:

- `core.*`
- `client.*`
- `resource.*`
- `search.*`
- `rules.*`
- `dependencies.*`
- `policy.*`
- `acknowledgment.*`
- `audit.*`
- `package.*`
- `maintenance.*`

Unknown operations return `CORE_OPERATION_UNKNOWN`.

# 11. Core operations

## 11.1 Health

Operation:

`core.health`

Request:

```json
{
  "include": [
    "database",
    "storage",
    "policy",
    "integrity"
  ]
}
```

Response:

```json
{
  "service": "healthy",
  "core_version": "2.0.0",
  "database": {
    "status": "healthy"
  },
  "storage": {
    "status": "healthy"
  },
  "policy": {
    "status": "verified",
    "generation": 8
  },
  "integrity": {
    "status": "verified"
  }
}
```

Health responses must not expose credentials, secret values, or sensitive internal paths.

A degraded dependency must be reported as degraded rather than silently reported as healthy.

## 11.2 Core capabilities

Operation:

`core.capabilities`

Returns the Core features, API extensions, resource types, and supported schema versions available to the client.

This operation is informational and does not grant permissions.

# 12. Client operations

## 12.1 Register client

Operation:

`client.register`

Registration is authorized through the local installation and administrative setup mechanism.

The request declares:

```json
{
  "application": {
    "name": "Example Agent Adapter",
    "version": "1.0.0",
    "integration_type": "mcp"
  },
  "requested_capabilities": [
    "resource.read",
    "resource.search",
    "rules.evaluate"
  ]
}
```

Core determines the actual granted capabilities.

A client must not receive capabilities merely because it requested them.

## 12.2 Read client identity

Operation:

`client.identity.get`

Returns the authenticated identity and granted capabilities of the calling client.

A client may not use this operation to inspect another client's private credentials.

# 13. Resource operations

## 13.1 Get resource

Operation:

`resource.get`

Request:

```json
{
  "resource_id": "01900000-0000-7000-8000-000000000010",
  "revision_id": null,
  "include_content": true,
  "include_dependencies": false
}
```

A null revision ID requests the current active revision.

Response:

```json
{
  "resource": {
    "resource_id": "01900000-0000-7000-8000-000000000010",
    "revision_id": "01900000-0000-7000-8000-000000000011",
    "resource_type": "standing_rule",
    "name": "Example Rule",
    "lifecycle": "active",
    "trust_status": "verified",
    "scope": {
      "type": "user"
    },
    "compatibility_version": "1.0.0",
    "content": {
      "media_type": "text/markdown",
      "text": "Example resource content."
    }
  }
}
```

Core must verify access to both metadata and content.

A client may be allowed to discover a resource without being allowed to read its content. In that case Core returns only authorized metadata or an explicit denial, according to the applicable disclosure policy.

## 13.2 List resources

Operation:

`resource.list`

Request:

```json
{
  "filters": {
    "resource_types": [
      "standing_rule",
      "skill"
    ],
    "lifecycle": [
      "active"
    ],
    "scope": "effective"
  },
  "limit": 50,
  "cursor": null,
  "sort": "name_ascending"
}
```

Response:

```json
{
  "items": [],
  "next_cursor": null,
  "total_estimate": null
}
```

The cursor is opaque and bound to the authenticated principal and query context.

Core must not disclose resources outside the client's permitted scope.

## 13.3 Create resource

Operation:

`resource.create`

Requires `resource.create`.

The request contains a resource descriptor and content reference or inline content within configured limits.

Core assigns or validates identities, checks scope and ownership, validates the schema, and records the creation in the audit ledger.

## 13.4 Update resource

Operation:

`resource.update`

Updates create immutable revisions.

Request:

```json
{
  "resource_id": "01900000-0000-7000-8000-000000000010",
  "expected_revision_id": "01900000-0000-7000-8000-000000000011",
  "change_summary": "Clarified applicability.",
  "descriptor_patch": {},
  "content": {
    "media_type": "text/markdown",
    "text": "Updated resource content."
  }
}
```

`expected_revision_id` is mandatory.

If the current revision differs, Core returns `CORE_REVISION_CONFLICT`.

The client must retrieve the latest revision and resolve the conflict explicitly.

Core must never silently overwrite a newer revision.

## 13.5 Archive, restore, delete

Operations:

- `resource.archive`
- `resource.restore`
- `resource.delete`

Delete means tombstoning, not immediate physical removal.

All lifecycle transitions are authorized and audited.

Organizational resources remain subject to organizational retention, legal preservation, and deletion restrictions.

# 14. Search operations

Operation:

`search.query`

Request:

```json
{
  "query": {
    "text": "database backup rules",
    "resource_types": [
      "standing_rule",
      "skill"
    ],
    "scope": "effective",
    "filters": {}
  },
  "limit": 20,
  "cursor": null
}
```

The initial search implementation may use deterministic text matching and indexed metadata.

Semantic search is optional and must be separately declared as a capability.

Search results must include:

- Resource ID.
- Revision ID.
- Resource type.
- Name.
- Match reason.
- Scope.
- Trust status.
- Compatibility information.

Search ranking must not override authority, permissions, or mandatory-rule requirements.

A high relevance score cannot make an unauthorized resource accessible.

# 15. Rule evaluation

Operation:

`rules.evaluate`

This is a central enforcement operation.

Request:

```json
{
  "context": {
    "agent": {
      "name": "Example Agent",
      "instance_id": "01900000-0000-7000-8000-000000000002"
    },
    "operation": "process_user_request",
    "task_classification": [
      "software_development"
    ],
    "resource_context": {
      "project": "example-project"
    }
  },
  "requested_resource_types": [
    "standing_rule",
    "skill"
  ],
  "context_budget": {
    "maximum_tokens": 12000
  },
  "include_optional_resources": true
}
```

The request must not include the user's entire conversation or prompt by default.

Adapters should provide only the minimum context needed for deterministic matching.

Response:

```json
{
  "decision": "allow_with_resources",
  "mandatory_complete": true,
  "mandatory_resources": [
    {
      "resource_id": "01900000-0000-7000-8000-000000000010",
      "revision_id": "01900000-0000-7000-8000-000000000011",
      "priority": 1,
      "content": "Mandatory standing rule content."
    }
  ],
  "conditional_resources": [],
  "required_actions": [],
  "conflicts": [],
  "warnings": [],
  "context_accounting": {
    "estimated_tokens": 150,
    "requested_budget": 12000
  },
  "policy_generation": 8,
  "change_sequence": 105
}
```

Possible decisions:

- `allow`
- `allow_with_resources`
- `block_policy`
- `block_acknowledgment`
- `block_integrity`
- `block_missing_dependency`
- `block_context_capacity`
- `block_unsupported_enforcement`
- `block_conflict`

## 15.1 Mandatory rules

Tier 1 mandatory rules must be evaluated before optional retrieval.

They must not be silently omitted to fit the context budget.

If mandatory content exceeds the declared budget, Core returns `block_context_capacity` with the relevant reason and required capacity information.

Adapters must not represent an incomplete mandatory result as successful enforcement.

## 15.2 Conditional resources

Tier 2 resources are matched using the registered deterministic matching language.

Core returns match explanations suitable for diagnostics.

The API does not permit arbitrary executable expressions supplied by an adapter.

## 15.3 Conflicts

When equal-authority rules conflict, Core returns an explicit conflict.

Example:

```json
{
  "conflict_id": "01900000-0000-7000-8000-000000000020",
  "type": "equal_authority_contradiction",
  "resource_ids": [
    "01900000-0000-7000-8000-000000000021",
    "01900000-0000-7000-8000-000000000022"
  ],
  "resolution": "requires_authorized_resolution"
}
```

Core must not guess which contradictory rule to obey.

# 16. Dependency resolution

Operation:

`dependencies.resolve`

Request:

```json
{
  "resource_ids": [
    "01900000-0000-7000-8000-000000000010"
  ],
  "resolution_mode": "active_compatible"
}
```

Response:

```json
{
  "status": "resolved",
  "ordered_resources": [],
  "missing_required": [],
  "missing_optional": [],
  "incompatible": [],
  "cycles": []
}
```

Core resolves dependencies using the authoritative resource registry and dependency resolver.

The resolver must:

1. Verify root resource permissions.
2. Resolve exact or permitted compatible revisions.
3. Check version constraints.
4. Detect cycles.
5. Produce a deterministic dependency order.
6. Identify missing and incompatible dependencies.
7. Apply organizational restrictions.
8. Return a complete resolution report.

The resolver must not silently substitute a different resource with a similar name.

# 17. Policy operations

Operation namespace:

`policy.*`

Initial operations:

- `policy.status`
- `policy.get_effective`
- `policy.verify_status`

These operations expose the local policy state and verification status.

The API must not allow ordinary agent integrations to install, modify, or bypass organizational policies.

Organizational policy bundles are received through the authenticated Dashboard synchronization channel.

The local Core verifies signatures, scope, sequence, compatibility, freshness, and integrity before activation.

A policy bundle must be activated atomically.

A rejected bundle must not partially modify active policy.

The API reports:

- Current policy generation.
- Last accepted policy sequence.
- Verification status.
- Last successful synchronization.
- Policy freshness state.
- Whether offline operation is permitted.
- Any enforcement degradation.

# 18. Acknowledgment operations

Initial operations:

- `acknowledgment.status`
- `acknowledgment.list_required`
- `acknowledgment.submit`

Acknowledgment status is evaluated by Core.

The client cannot mark an acknowledgment as complete without an authenticated user action.

Submission request:

```json
{
  "requirement_id": "01900000-0000-7000-8000-000000000030",
  "disclosure_revision_id": "01900000-0000-7000-8000-000000000031",
  "action": "acknowledge"
}
```

Core establishes the authenticated principal and timestamp independently.

A client-provided timestamp or user ID cannot override authenticated identity.

Acknowledgment requirements and restrictions remain governed by the Dashboard policy and local Core enforcement.

# 19. Audit operations

Initial operations:

- `audit.submit`
- `audit.read`

Agent integrations may submit events about supported lifecycle outcomes.

Core must validate the authenticated client and event type.

Audit event envelope:

```json
{
  "event_id": "01900000-0000-7000-8000-000000000040",
  "event_type": "mandatory_resources_injected",
  "occurred_at": "2026-12-12T12:00:00Z",
  "client_instance_id": "01900000-0000-7000-8000-000000000002",
  "correlation_id": "01900000-0000-7000-8000-000000000041",
  "details": {
    "resource_ids": [
      "01900000-0000-7000-8000-000000000010"
    ]
  }
}
```

Core records receipt time, authenticated identity, validation result, and authoritative state.

Duplicate event IDs must be idempotent.

Audit records must not include prompts, conversation contents, credentials, or secret values by default.

An adapter must not be allowed to forge Core-generated policy or permission events.

# 20. Package operations

Initial operations:

- `package.validate`
- `package.import`
- `package.export`
- `package.import_status`

These operations use the Synlibra Shared Resource Package Standard.

Validation and import are separate operations.

Validation does not activate resources.

Import must specify an explicit import intention:

- Existing resource.
- Copy.
- Organizational resource.

The import operation must revalidate package integrity and relevant authorization. A previous validation result cannot be treated as permanent authorization.

All imports must be atomic with respect to registry activation.

A failed import must not leave partially activated resources.

# 21. Maintenance operations

Initial operations:

- `maintenance.backup`
- `maintenance.backup.verify`
- `maintenance.restore`
- `maintenance.integrity_check`

These operations require explicit maintenance capabilities.

Restore must run through a controlled maintenance lifecycle.

Core must not accept ordinary agent requests while a restore is in progress.

Before restoring, the implementation must verify the backup manifest and content hashes.

A restore failure must leave the system in a defined recovery state rather than silently reopening a partially restored database.

# 22. Concurrency and transactions

All writes use transactional database operations.

Resource updates use optimistic concurrency.

Every successful mutation increments the monotonic local `change_sequence`.

Policy activation increments `policy_generation`.

These counters are separate:

- `change_sequence` tracks local authoritative state changes.
- `policy_generation` tracks effective organizational policy changes.

Clients must not use either value as a substitute for authorization.

Mutations that depend on a previously read state must supply the expected revision or generation.

The Core must return a conflict when the expected state has changed.

# 23. Cache behavior

Clients may cache non-sensitive resource data when permitted.

Cache entries must be associated with:

- Resource ID.
- Revision ID.
- API version.
- Policy generation.
- Relevant authorization context.
- Local change sequence.

Cached data must not override a current denial.

The Core provides:

`core.changes_since`

Request:

```json
{
  "change_sequence": 100
}
```

Response:

```json
{
  "current_change_sequence": 105,
  "changes": [
    {
      "sequence": 101,
      "entity_type": "resource",
      "entity_id": "01900000-0000-7000-8000-000000000010",
      "change_type": "revision_created"
    }
  ],
  "full_refresh_required": false
}
```

If the change history is no longer available, Core returns `full_refresh_required: true`.

Security-sensitive operations must always be authorized against current Core state, regardless of client cache state.

# 24. Timeouts and retry behavior

Default request timeout: 30 seconds.

Operations may declare narrower or broader limits within Core's configured safety bounds.

Read operations may be retried when safe.

Write operations require idempotency handling.

Every mutation must have an idempotency key or a unique operation identity.

Repeating an identical completed operation with the same idempotency key must not create duplicate resources, revisions, or audit events.

A request timeout does not prove that a mutation failed.

The client must query the operation result or retry with the same idempotency key.

Core must not perform an operation twice merely because a client did not receive its first response.

# 25. Cancellation

A client may request cancellation of supported long-running operations.

Cancellation is cooperative.

Core must identify whether the operation:

- Has not started.
- Is running.
- Has completed.
- Can no longer be cancelled.
- Was cancelled successfully.

An operation that has committed must not be reported as cancelled.

# 26. Streaming and large content

Version 1 uses bounded messages.

Large resource content must use a separate transfer mechanism in a future compatible extension.

Any future streaming mechanism must:

- Authenticate the same client identity.
- Enforce resource permissions.
- Enforce maximum transfer sizes.
- Verify final content hashes.
- Support cancellation.
- Avoid exposing arbitrary filesystem paths.
- Prevent partial content from being activated.

The initial implementation may use bounded chunked transfers over the authenticated IPC connection where necessary, with an explicit transfer ID and integrity verification.

# 27. Error registry

All errors use stable machine-readable codes.

## 27.1 Protocol errors

| Code | Meaning |
|---|---|
| `CORE_PROTOCOL_INVALID` | Invalid protocol |
| `CORE_VERSION_UNSUPPORTED` | Unsupported API version |
| `CORE_MESSAGE_INVALID` | Invalid message |
| `CORE_MESSAGE_TOO_LARGE` | Message exceeds limit |
| `CORE_OPERATION_UNKNOWN` | Unknown operation |
| `CORE_REQUEST_DUPLICATE` | Invalid duplicate request |
| `CORE_REQUEST_TIMEOUT` | Request timed out |
| `CORE_REQUEST_CANCELLED` | Operation cancelled |

## 27.2 Authentication and authorization

| Code | Meaning |
|---|---|
| `CORE_AUTH_FAILED` | Authentication failed |
| `CORE_CLIENT_UNKNOWN` | Client is not registered |
| `CORE_CLIENT_REVOKED` | Client is revoked |
| `CORE_PERMISSION_DENIED` | Operation not permitted |
| `CORE_SCOPE_DENIED` | Resource outside permitted scope |
| `CORE_POLICY_REJECTED` | Organizational policy prohibits operation |

## 27.3 Resource errors

| Code | Meaning |
|---|---|
| `CORE_RESOURCE_NOT_FOUND` | Resource not found or not disclosable |
| `CORE_REVISION_NOT_FOUND` | Revision unavailable |
| `CORE_REVISION_CONFLICT` | Expected revision mismatch |
| `CORE_RESOURCE_INVALID` | Invalid resource |
| `CORE_RESOURCE_INACTIVE` | Resource not active |
| `CORE_RESOURCE_QUARANTINED` | Resource quarantined |
| `CORE_RESOURCE_TOMBSTONED` | Resource deleted or tombstoned |
| `CORE_IDENTITY_CONFLICT` | Identity conflict |
| `CORE_DEPENDENCY_MISSING` | Required dependency missing |
| `CORE_DEPENDENCY_INCOMPATIBLE` | Dependency incompatible |
| `CORE_DEPENDENCY_CYCLE` | Dependency cycle |

## 27.4 Enforcement errors

| Code | Meaning |
|---|---|
| `CORE_RULE_CONFLICT` | Contradictory rules |
| `CORE_MANDATORY_INCOMPLETE` | Mandatory content incomplete |
| `CORE_CONTEXT_CAPACITY` | Mandatory content exceeds budget |
| `CORE_ACKNOWLEDGMENT_REQUIRED` | Required acknowledgment missing |
| `CORE_INTEGRITY_FAILURE` | Integrity verification failure |
| `CORE_POLICY_STALE` | Policy freshness requirement violated |
| `CORE_ENFORCEMENT_UNAVAILABLE` | Required enforcement unavailable |

## 27.5 Storage and maintenance errors

| Code | Meaning |
|---|---|
| `CORE_DATABASE_UNAVAILABLE` | Database unavailable |
| `CORE_STORAGE_UNAVAILABLE` | Storage unavailable |
| `CORE_STORAGE_LIMIT` | Storage limit exceeded |
| `CORE_BACKUP_INVALID` | Invalid backup |
| `CORE_RESTORE_FAILED` | Restore failed |
| `CORE_INTEGRITY_CHECK_FAILED` | Integrity check failed |
| `CORE_INTERNAL_ERROR` | Unexpected internal failure |

Retryability must be explicitly included in the response.

Clients must not automatically retry permanent authorization, policy, integrity, or compatibility failures.

# 28. Logging and privacy

Core may log:

- Request ID.
- Operation.
- Authenticated client identity.
- Authenticated principal.
- Timestamp.
- Result.
- Error code.
- Duration.
- Relevant resource IDs.
- Policy generation.
- Change sequence.

Core must not log by default:

- User prompts.
- Conversation transcripts.
- Secret values.
- API keys.
- Passwords.
- Authentication tokens.
- Private resource content unrelated to the event.

Diagnostic logging must not weaken the privacy boundary.

# 29. Failure behavior

Failures must be explicit.

Core must distinguish:

- Service unavailable.
- Authentication failure.
- Permission denial.
- Stale policy.
- Invalid resource.
- Incomplete mandatory retrieval.
- Integrity failure.
- Unsupported API behavior.

An agent integration must not report success when Core has not confirmed success.

For required enforcement, the adapter must block continuation when Core cannot establish a trustworthy decision and the host supports blocking.

Where the host cannot block, the adapter must disclose that limitation and report the operation as advisory rather than enforced.

Optional retrieval may fail without blocking only where the applicable policy permits it.

# 30. Security requirements

- Authenticated local IPC.
- No default network listener.
- No direct database access by clients.
- Strict message-size limits.
- Strict schema validation.
- Explicit capability authorization.
- Scope-aware resource authorization.
- No client-controlled identity elevation.
- No arbitrary SQL operations.
- No arbitrary code execution through API fields.
- No trust escalation through package metadata.
- Immediate revocation of client authority.
- Transactional resource mutations.
- Optimistic concurrency.
- Idempotent mutation handling.
- Safe error messages.
- No secrets or prompts in ordinary audit events.

# 31. Reference client library

Synlibra must provide a shared client library for agent adapters and compatible applications.

The library should provide:

- Connection management.
- Protocol negotiation.
- Message framing.
- Authentication integration.
- Request correlation.
- Timeout management.
- Retry and idempotency handling.
- Structured errors.
- Typed API models.
- Resource retrieval.
- Rule evaluation.
- Dependency resolution.
- Cache invalidation.
- Diagnostics.

Agent-specific adapters should use this library rather than implement the transport protocol independently.

# 32. Conformance requirements

A conforming Core implementation must pass tests covering:

1. Protocol negotiation.
2. Unsupported protocol versions.
3. Message framing.
4. Invalid and oversized messages.
5. Authenticated IPC.
6. Unregistered clients.
7. Revoked clients.
8. Capability restrictions.
9. Resource-level permission checks.
10. Resource retrieval.
11. Resource search.
12. Resource revision creation.
13. Optimistic concurrency conflicts.
14. Mandatory rule evaluation.
15. Tier 1 completeness.
16. Context capacity failures.
17. Equal-authority conflicts.
18. Dependency resolution.
19. Missing dependencies.
20. Dependency cycles.
21. Policy status.
22. Acknowledgment enforcement.
23. Audit event idempotency.
24. Package validation and import.
25. Cache invalidation.
26. Duplicate mutation requests.
27. Timeout and cancellation.
28. Backup and restoration.
29. Privacy-preserving diagnostics.
30. Failure behavior when enforcement is unavailable.

A conforming client implementation must demonstrate that it:

- Authenticates correctly.
- Does not claim capabilities it lacks.
- Does not bypass Core permissions.
- Does not silently ignore mandatory decisions.
- Handles errors explicitly.
- Handles duplicate requests safely.
- Invalidates stale cached data.
- Does not expose credentials or private content.

# 33. Implementation sequence

**Phase 1 — Protocol foundation**
- Define API schemas.
- Implement framing.
- Implement version negotiation.
- Implement authenticated IPC.
- Implement common envelopes.
- Implement structured errors.

**Phase 2 — Resource API**
- Client registration.
- Resource retrieval.
- Resource listing.
- Resource creation and revision updates.
- Lifecycle operations.
- Search.

**Phase 3 — Enforcement API**
- Rule evaluation.
- Mandatory resource handling.
- Dependency resolution.
- Conflict reporting.
- Context capacity enforcement.

**Phase 4 — Organizational interfaces**
- Policy status.
- Acknowledgment status and submission.
- Policy generation tracking.
- Audit synchronization interfaces.

**Phase 5 — Packages and maintenance**
- Package validation.
- Import and export.
- Backup and restore.
- Integrity verification.

**Phase 6 — Hardening**
- Authorization tests.
- Revocation tests.
- Concurrency tests.
- Failure injection.
- Performance tests.
- Security review.
- Adapter conformance tests.

# 34. Final architectural rules

1. Core owns authoritative local state.
2. Clients communicate through the Core API.
3. Agent integrations remain thin.
4. Dashboard does not directly manipulate Core databases.
5. All operations are authenticated and authorized.
6. Resource revisions are immutable.
7. Writes are transactional and concurrency-safe.
8. Mandatory enforcement cannot silently degrade.
9. Cache data never overrides current authority.
10. Organizational policies are signed and verified.
11. Errors are structured and stable.
12. The API is independent of individual agent applications.
13. Compatibility is explicit rather than assumed.
14. Security and privacy boundaries are enforced by Core, not delegated to adapters.

**End of specification.**