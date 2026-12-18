# Synlibra Core API Specification

**Document type:** Normative implementation specification  
**Component:** Synlibra Core  
**Interface:** Local authenticated IPC API  
**Protocol:** Synlibra Core Protocol (SCP) 1.0  
**Serialization:** UTF-8 JSON  
**Status:** Implementation baseline  
**Consumers:** Synlibra Agent Integrations, local management tools, authorized local applications

---

## 1. Purpose

This specification defines the interface through which local applications and agent integrations communicate with Synlibra Core.

Core owns all authoritative operations involving:

- Resource discovery and retrieval.
- Standing-rule evaluation.
- Resource creation and revision management.
- Permissions and authorization.
- Dependency resolution.
- Organizational policy enforcement.
- Acknowledgment verification.
- Agent registration and capability determination.
- Audit recording.
- Local state and health reporting.
- Package import and export coordination.

An adapter translates its host application's events and requirements into Core API requests. It must not independently implement resource authorization, policy interpretation, matching, or dependency resolution.

The API must support multiple agents accessing the same local Synlibra installation.

## 2. Architecture and transport

### 2.1 Local-only communication

Core exposes a local IPC endpoint.

| Platform | Transport |
|---|---|
| Windows | Authenticated Windows named pipe |
| Linux | Authenticated Unix domain socket |
| macOS | Authenticated Unix domain socket |

The initial implementation must not expose a TCP listener.

Remote Dashboard communication is a separate outbound HTTPS interface and is not part of this API.

### 2.2 Endpoint locations

Use a stable application-specific endpoint name.

Initial defaults:

| Platform | Endpoint |
|---|---|
| Windows | `\\.\pipe\synlibra-core-v1` |
| Linux | `/run/user/<uid>/synlibra/core-v1.sock` |
| macOS | `$HOME/Library/Application Support/Synlibra/run/core-v1.sock` |

If a system service is used, its socket location may differ, but the application must retain equivalent access controls.

The actual endpoint must be discoverable through a controlled local installation/configuration mechanism. Clients must not guess arbitrary socket locations.

### 2.3 Transport security

Windows:

- Use named-pipe security descriptors.
- Restrict access to the intended user and authorized local service identities.
- Identify the connecting process through operating-system facilities.
- Do not trust a client-supplied username or process name as identity proof.

Linux/macOS:

- Set socket filesystem permissions to owner-only by default.
- Validate peer credentials using supported operating-system mechanisms.
- Reject unauthorized user or process identities.
- Protect the socket directory against replacement and symlink attacks.

All platforms:

- Validate client identity before granting an authenticated API session.
- Do not treat possession of the endpoint path as authorization.
- Recheck authorization on protected operations.
- Do not expose credentials in diagnostics.
- Reject malformed or oversized messages before processing them.

## 3. Protocol conventions

### 3.1 Request envelope

Every request uses the following structure:

```json
{
  "protocol": "synlibra.core",
  "protocol_version": "1.0",
  "request_id": "019b7d50-2a11-7b91-9b6a-1c6d4d5f8a20",
  "method": "resource.get",
  "agent_instance_id": "019b7d51-2a11-7b91-9b6a-1c6d4d5f8a20",
  "idempotency_key": null,
  "params": {}
}
```

| Field | Required | Description |
|---|---|---|
| `protocol` | Yes | Must equal `synlibra.core` |
| `protocol_version` | Yes | Negotiated protocol version |
| `request_id` | Yes | UUIDv7 identifying this request |
| `method` | Yes | Registered method identifier |
| `agent_instance_id` | Conditional | Registered agent instance for agent operations |
| `idempotency_key` | Conditional | UUIDv7 or equivalent unique request key |
| `params` | Yes | Method-specific object |

A request ID identifies a single request/response exchange. An idempotency key identifies an operation that must not be performed twice when a client retries after an uncertain result.

### 3.2 Response envelope

Successful response:

```json
{
  "protocol": "synlibra.core",
  "protocol_version": "1.0",
  "request_id": "019b7d50-2a11-7b91-9b6a-1c6d4d5f8a20",
  "status": "success",
  "data": {},
  "error": null
}
```

Failed response:

```json
{
  "protocol": "synlibra.core",
  "protocol_version": "1.0",
  "request_id": "019b7d50-2a11-7b91-9b6a-1c6d4d5f8a20",
  "status": "error",
  "data": null,
  "error": {
    "code": "CORE.PERMISSION.DENIED",
    "message": "The operation is not authorized.",
    "retryable": false,
    "details": {}
  }
}
```

Error messages are safe for client display. Internal stack traces, secrets, private paths, and raw SQL errors must not be returned.

### 3.3 JSON rules

- UTF-8 only.
- Duplicate object keys rejected.
- Non-finite numeric values rejected.
- Unknown fields rejected for security-sensitive method parameters unless explicitly designated as extension data.
- All method parameters validated against their registered schema.
- Maximum JSON nesting depth: 64.
- Maximum ordinary request size: 1 MiB.
- Maximum ordinary response size: 4 MiB.
- Larger content must use the transfer API.

### 3.4 Framing

Use length-prefixed messages:

1. Four-byte unsigned big-endian payload length.
2. Exact number of UTF-8 JSON bytes specified by the prefix.

Reject messages with zero length or a length above the negotiated maximum.

A connection may carry multiple sequential request/response exchanges. The initial protocol does not require concurrent out-of-order responses on one connection.

Clients may open multiple authenticated connections where parallelism is needed.

## 4. Protocol negotiation

On connection, the client must call `system.hello` before other methods.

Example:

```json
{
  "protocol": "synlibra.core",
  "protocol_version": "1.0",
  "request_id": "019b7d50-2a11-7b91-9b6a-1c6d4d5f8a20",
  "method": "system.hello",
  "agent_instance_id": null,
  "idempotency_key": null,
  "params": {
    "supported_protocol_versions": ["1.0"],
    "client_name": "example-adapter",
    "client_version": "1.0.0",
    "supported_features": [
      "resource.retrieval",
      "resource.dependencies"
    ]
  }
}
```

Response:

```json
{
  "protocol": "synlibra.core",
  "protocol_version": "1.0",
  "request_id": "019b7d50-2a11-7b91-9b6a-1c6d4d5f8a20",
  "status": "success",
  "data": {
    "core_version": "1.0.0",
    "selected_protocol_version": "1.0",
    "supported_features": [
      "resource.retrieval",
      "resource.dependencies",
      "resource.management",
      "rules.evaluation",
      "policy.status",
      "content.transfer"
    ],
    "maximum_request_bytes": 1048576,
    "maximum_response_bytes": 4194304,
    "maximum_transfer_bytes": 268435456
  },
  "error": null
}
```

If no common protocol version exists, return `CORE.API.VERSION_UNSUPPORTED` and close the connection.

A client must not assume an optional feature exists merely because a newer Core version is installed. Feature support is explicitly advertised.

## 5. Authentication and agent registration

### 5.1 Authentication principles

Operating-system peer identity establishes the connecting local security principal.

Agent registration establishes the application's identity and authorized capability profile.

Neither identity mechanism alone grants unrestricted access.

Core determines:

- Which local principal is connecting.
- Whether the principal is active.
- Whether the agent instance is registered.
- Whether the agent instance belongs to the current machine.
- Which operations are allowed.
- Which capabilities the host integration has been approved to use.

A client must not be able to claim a higher capability level in its request.

### 5.2 Registration

Method: `agent.register`

Purpose: Register an agent integration following an authorized installation or setup operation.

Parameters:

```json
{
  "agent_type": "example.agent",
  "agent_name": "Example Agent",
  "adapter_version": "1.0.0",
  "requested_capabilities": [
    "resource.retrieval",
    "lifecycle.interception"
  ],
  "host_profile": {
    "host_version": "1.2.0",
    "supported_events": [
      "before_request"
    ]
  }
}
```

Core verifies that the registration operation is authorized.

The requested capabilities are informational requests, not grants.

Response:

```json
{
  "agent_instance_id": "019b7d51-2a11-7b91-9b6a-1c6d4d5f8a20",
  "status": "active",
  "capability_level": 1,
  "granted_capabilities": [
    "resource.retrieval"
  ],
  "core_api_version": "1.0"
}
```

Core may grant fewer capabilities than requested.

Registration must not be automatically granted to any process that connects to the IPC endpoint.

### 5.3 Capability levels

| Level | Name | Meaning |
|---|---|---|
| 1 | Advisory retrieval | Core can provide resources, but host enforcement is not verified |
| 2 | Lifecycle enforcement | Host integration can reliably intercept supported lifecycle events |
| 3 | Execution enforcement | Host integration can reliably control supported execution operations |

The capability level applies only to the verified host integration profile.

A level 3 designation does not imply that every operation in the host application is enforceable.

Core must not report successful blocking, interception, or acknowledgment merely because it returned an API response.

### 5.4 Agent identity

Agent requests must identify their registered agent instance.

Core derives the authenticated principal and machine from the operating-system connection and registration record.

It must reject:

- Unknown agent instances.
- Revoked instances.
- Instances belonging to another machine.
- Instances whose principal is disabled.
- Claimed capabilities not granted to the instance.

## 6. Method registry

The following methods define the initial API surface.

| Method | Purpose |
|---|---|
| `system.hello` | Protocol negotiation |
| `system.health` | Core health |
| `system.capabilities` | Core capability discovery |
| `agent.register` | Authorized agent registration |
| `agent.get_status` | Registration and capability status |
| `agent.heartbeat` | Agent liveness |
| `resource.get` | Retrieve resource |
| `resource.list` | List resource metadata |
| `resource.retrieve` | Retrieve resources matching context |
| `resource.evaluate_rules` | Evaluate applicable rules |
| `resource.create` | Create a resource |
| `resource.update` | Create a new revision |
| `resource.set_state` | Change lifecycle state |
| `resource.resolve_dependencies` | Resolve dependencies |
| `resource.get_revision` | Retrieve historical revision |
| `permission.check` | Check an authorization decision |
| `acknowledgment.get_status` | Check acknowledgment requirements |
| `acknowledgment.submit` | Submit acknowledgment evidence |
| `policy.get_status` | Get current organizational policy state |
| `policy.get_requirements` | Get applicable mandatory requirements |
| `content.begin_transfer` | Start a content transfer |
| `content.transfer_chunk` | Transfer a content chunk |
| `content.finish_transfer` | Verify and finalize transfer |
| `content.cancel_transfer` | Cancel transfer |
| `changes.get_since` | Get committed change records |
| `audit.get_events` | Read authorized audit events |
| `package.validate` | Validate package without activation |
| `package.import` | Import a package |
| `package.export` | Export selected resources |
| `maintenance.health_check` | Run database and storage checks |

Not every method needs to be implemented in the first coding assignment. Method identifiers and schemas must remain stable once released.

## 7. System methods

### 7.1 `system.health`

Returns:

```json
{
  "status": "healthy",
  "database": {
    "status": "healthy",
    "schema_version": 1
  },
  "blob_store": {
    "status": "healthy"
  },
  "policy": {
    "status": "active",
    "last_verified_at": "2026-12-12T12:00:00.000Z"
  },
  "degraded_reasons": []
}
```

Health states:

- `healthy`
- `degraded`
- `unhealthy`
- `recovery_required`

A healthy database does not necessarily mean organizational policy is current or every registered resource is available.

Health reporting must distinguish these conditions.

### 7.2 `system.capabilities`

Returns:

- Core version.
- Supported protocol versions.
- Supported resource types.
- Supported matching-language versions.
- Supported package formats.
- Supported feature identifiers.
- Maximum message and transfer sizes.
- Current database schema version.

This method must not expose internal secrets, trust-anchor private material, or arbitrary local configuration.

## 8. Resource retrieval

### 8.1 `resource.get`

Parameters:

```json
{
  "resource_id": "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20",
  "include_content": true,
  "revision_id": null
}
```

Rules:

- Core authorizes access before returning content.
- If `revision_id` is null, retrieve the current revision.
- A specified revision must belong to the requested resource.
- Quarantined, deleted, or otherwise unavailable resources are not returned through ordinary retrieval.
- Organizational restrictions remain enforced.
- Large content uses a transfer reference instead of inline content.

Response:

```json
{
  "resource": {
    "id": "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20",
    "type": "standing_rule",
    "name": "Example standing rule",
    "revision_id": "019b7d44-2a11-7b91-9b6a-1c6d4d5f8a20",
    "revision_sequence": 1,
    "scope": "local_shared",
    "trust_level": "verified",
    "lifecycle_state": "active"
  },
  "content": {
    "delivery": "inline",
    "value": {}
  }
}
```

### 8.2 `resource.list`

Parameters:

```json
{
  "filters": {
    "resource_types": ["standing_rule", "skill"],
    "lifecycle_states": ["active"],
    "tags_all": [],
    "scopes": ["personal", "local_shared"]
  },
  "page_size": 100,
  "continuation_token": null,
  "sort": "name_ascending"
}
```

Rules:

- Every result is authorization-filtered.
- The caller cannot use filters to access forbidden scope.
- Pagination is bounded.
- Continuation tokens are opaque and validated by Core.
- Maximum page size is 500.
- Resource content is not returned by default.

### 8.3 `resource.retrieve`

This is the primary context-retrieval method for agent integrations.

Parameters:

```json
{
  "context": {
    "request_type": "code_review",
    "application": "example.agent",
    "tags": ["security", "code"],
    "resource_types": [
      "standing_rule",
      "fact",
      "skill"
    ]
  },
  "limits": {
    "maximum_results": 100,
    "maximum_content_bytes": 262144
  },
  "include_dependencies": true
}
```

Core must:

1. Authenticate the caller.
2. Determine its permissions and applicable scope.
3. Load applicable mandatory Tier 1 rules.
4. Evaluate Tier 2 matching conditions.
5. Apply organizational restrictions.
6. Resolve dependencies.
7. Apply deterministic ordering.
8. Calculate the result completeness status.
9. Return resources and provenance.

The context fields are matching inputs, not proof of identity or authorization.

Response:

```json
{
  "retrieval_id": "019b7d60-2a11-7b91-9b6a-1c6d4d5f8a20",
  "status": "complete",
  "resources": [],
  "mandatory_resource_count": 0,
  "optional_resource_count": 0,
  "omitted_resource_count": 0,
  "change_sequence": 125,
  "policy_generation": 8,
  "warnings": []
}
```

Possible statuses:

- `complete`
- `complete_with_warnings`
- `incomplete`
- `blocked`

Mandatory resources must never be silently discarded to meet a size limit.

If mandatory content cannot fit within the requested budget, Core must return `incomplete` or `blocked` with an explicit reason. The adapter must not claim that all mandatory resources were supplied.

The exact matching grammar, ordering, conflict handling, and rule-evaluation semantics are defined in the Core Matching Specification.

### 8.4 `resource.evaluate_rules`

This method evaluates applicable rules without requiring the caller to retrieve every resource separately.

Parameters:

```json
{
  "context": {
    "request_type": "file_operation",
    "operation": "delete",
    "resource_tags": ["user_data"]
  },
  "operation_id": "019b7d61-2a11-7b91-9b6a-1c6d4d5f8a20"
}
```

Response:

```json
{
  "decision": "allow",
  "completeness": "complete",
  "matched_rules": [],
  "mandatory_requirements": [],
  "conflicts": [],
  "policy_generation": 8,
  "change_sequence": 125,
  "decision_id": "019b7d62-2a11-7b91-9b6a-1c6d4d5f8a20"
}
```

Decision values:

- `allow`
- `deny`
- `require_acknowledgment`
- `review_required`
- `incomplete`
- `conflict`

A conflict must not be resolved by arbitrarily selecting one of two contradictory equal-authority rules.

The adapter must treat `deny`, `require_acknowledgment`, `incomplete`, and `conflict` as non-permissive outcomes.

An `allow` response is an evaluation result, not proof that the host actually executed or enforced the operation.

## 9. Resource management

These methods require explicit resource-management permissions.

### 9.1 `resource.create`

Parameters:

```json
{
  "resource": {},
  "expected_scope": "personal",
  "change_reason": "Initial creation"
}
```

Core validates:

- Resource envelope.
- Resource type.
- Payload schema.
- Scope authorization.
- Ownership.
- Dependencies.
- Trust and lifecycle constraints.

The operation creates the resource and first revision atomically.

Response includes:

- Resource ID.
- Revision ID.
- Revision sequence.
- Current change sequence.

### 9.2 `resource.update`

Parameters:

```json
{
  "resource_id": "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20",
  "expected_revision_id": "019b7d44-2a11-7b91-9b6a-1c6d4d5f8a20",
  "resource_content": {},
  "change_reason": "Corrected rule wording"
}
```

Core must:

- Authorize the update.
- Validate the content.
- Check the expected current revision.
- Create an immutable new revision.
- Update the current revision pointer atomically.
- Record the audit event.

A mismatch returns `CORE.RESOURCE.REVISION_CONFLICT`.

### 9.3 `resource.set_state`

Parameters:

```json
{
  "resource_id": "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20",
  "expected_revision_id": "019b7d44-2a11-7b91-9b6a-1c6d4d5f8a20",
  "new_state": "inactive",
  "reason": "No longer required"
}
```

Core validates the transition and any organizational restrictions.

Quarantine and deletion cannot be bypassed by an ordinary lifecycle change request.

### 9.4 `resource.get_revision`

Returns an immutable historical revision. It does not make that revision active.

### 9.5 `resource.resolve_dependencies`

Parameters:

```json
{
  "resource_id": "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20",
  "revision_id": "019b7d44-2a11-7b91-9b6a-1c6d4d5f8a20"
}
```

Response contains:

- Resolved dependencies.
- Exact resolved revision IDs.
- Required and optional classifications.
- Missing dependencies.
- Dependency validation status.
- Resolution warnings.

The resolver must not download or install arbitrary dependencies from network locations.

## 10. Permission API

### 10.1 `permission.check`

Parameters:

```json
{
  "principal_id": "019b7d70-2a11-7b91-9b6a-1c6d4d5f8a20",
  "resource_id": "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20",
  "permission": "resource.read"
}
```

Core derives the actual connecting principal and verifies that the requested principal is either the authenticated principal or a permitted administrative target.

Response:

```json
{
  "allowed": true,
  "decision_source": "local_permission",
  "reason_code": null,
  "authorization_generation": 22
}
```

Decision sources may include:

- `system_baseline`
- `local_permission`
- `organization_policy`
- `explicit_deny`

This method is informational. Protected methods must perform their own authorization checks. A client cannot use a previously returned permission decision as a reusable authorization token.

## 11. Acknowledgment API

### 11.1 `acknowledgment.get_status`

Returns applicable acknowledgment requirements for the authenticated principal.

Response:

```json
{
  "requirements": [
    {
      "requirement_id": "org.security.disclosure.2026",
      "revision_id": "019b7d71-2a11-7b91-9b6a-1c6d4d5f8a20",
      "required": true,
      "non_overridable": true,
      "status": "pending",
      "deadline": null
    }
  ],
  "blocking": true
}
```

### 11.2 `acknowledgment.submit`

Parameters:

```json
{
  "requirement_id": "org.security.disclosure.2026",
  "revision_id": "019b7d71-2a11-7b91-9b6a-1c6d4d5f8a20",
  "evidence": {
    "type": "host_verified_user_action",
    "host_event_id": "example-event-id"
  }
}
```

Core verifies the registered host integration's ability to establish the acknowledgment action.

A client cannot supply an arbitrary employee identity or timestamp and have it accepted as verified.

Response:

```json
{
  "acknowledgment_id": "019b7d72-2a11-7b91-9b6a-1c6d4d5f8a20",
  "verification_status": "verified",
  "requirement_status": "satisfied"
}
```

If the adapter cannot prove the required user action, Core may record an unverified attempt but must not satisfy a mandatory verified requirement.

## 12. Policy API

### 12.1 `policy.get_status`

Returns:

- Organization enrollment status.
- Active policy sequence.
- Policy generation.
- Last verified timestamp.
- Freshness deadline.
- Policy verification status.
- Whether new synchronization is required.
- Whether the current policy is still within its permitted offline period.

Never expose private signing material.

### 12.2 `policy.get_requirements`

Returns applicable mandatory requirements for the authenticated principal, machine, agent, and requested scope.

A requirement may be:

- A mandatory resource.
- An acknowledgment.
- A restriction.
- A required dependency.
- A policy freshness condition.

The adapter must not assume that an empty result means no restrictions unless Core also reports the policy evaluation as complete and valid.

## 13. Content transfer API

Large content must not be embedded in ordinary requests or responses.

### 13.1 `content.begin_transfer`

Parameters:

```json
{
  "direction": "upload",
  "content_size": 10485760,
  "sha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
  "media_type": "application/octet-stream",
  "purpose": "resource_revision"
}
```

Response:

```json
{
  "transfer_id": "019b7d80-2a11-7b91-9b6a-1c6d4d5f8a20",
  "maximum_chunk_size": 262144,
  "expires_at": "2026-12-12T12:15:00.000Z"
}
```

Core authorizes the transfer and associates it with the authenticated client and intended operation.

### 13.2 `content.transfer_chunk`

Parameters:

```json
{
  "transfer_id": "019b7d80-2a11-7b91-9b6a-1c6d4d5f8a20",
  "chunk_index": 0,
  "offset": 0,
  "data_base64": "..."
}
```

Rules:

- Maximum chunk size: 256 KiB.
- Chunk indexes and offsets must match.
- Duplicate chunks must be handled idempotently.
- Out-of-range offsets are rejected.
- Transfer ownership must match the authenticated connection.
- Base64 decoding errors are rejected.
- Partial content must never become an active resource.

### 13.3 `content.finish_transfer`

Core verifies:

- Total size.
- Complete chunk coverage.
- Final SHA-256.
- Intended operation authorization.
- Content type constraints.

Only then may the content become eligible for attachment or resource revision storage.

### 13.4 Transfer cancellation and expiry

- Clients may explicitly cancel transfers.
- Expired transfers are discarded.
- Interrupted transfers cannot be treated as complete.
- Temporary storage is reclaimed safely.
- Transfers cannot be reused across unrelated principals or agent instances.

The default transfer lifetime is 15 minutes and may be configured by Core within bounded limits.

## 14. Change notification API

### 14.1 `changes.get_since`

Parameters:

```json
{
  "after_sequence": 125,
  "maximum_results": 500
}
```

Response:

```json
{
  "changes": [],
  "latest_sequence": 130,
  "has_more": false
}
```

The API returns committed changes after the supplied sequence.

Clients must:

- Track their last successfully processed sequence.
- Invalidate relevant caches.
- Recheck permissions and policy after relevant changes.
- Handle missing or pruned history through a full-refresh response.

Change notifications are not authorization decisions. Every protected operation still checks current Core state.

## 15. Audit API

### 15.1 `audit.get_events`

Parameters:

```json
{
  "after_sequence": 100,
  "maximum_results": 100,
  "filters": {
    "event_types": [],
    "target_id": null
  }
}
```

Audit access requires explicit permission.

Core must apply scope restrictions before returning records. Ordinary agents should not automatically receive the complete local audit history.

Audit records returned by this method must be read-only.

## 16. Package API

### 16.1 `package.validate`

Validates a package without activating its contents.

Parameters:

```json
{
  "transfer_id": "019b7d80-2a11-7b91-9b6a-1c6d4d5f8a20",
  "operation": "copy"
}
```

Returns:

- Structural validation result.
- File integrity result.
- Signature verification result.
- Publisher trust result.
- Resource validation results.
- Dependency validation results.
- Compatibility warnings.
- Proposed identity remapping.
- Required permissions.

Validation must not modify active resources.

### 16.2 `package.import`

Parameters:

```json
{
  "validated_import_id": "019b7d81-2a11-7b91-9b6a-1c6d4d5f8a20",
  "operation": "copy",
  "expected_changes": []
}
```

Core must verify that the validation result is still valid and applicable.

The operation must be atomic from the perspective of active resource state.

### 16.3 `package.export`

Parameters:

```json
{
  "resource_ids": [
    "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20"
  ],
  "include_required_dependencies": true,
  "sign": false
}
```

Export must authorize access to every selected resource and dependency.

Large exports use the content-transfer API.

Signing requires an authorized signing key. An adapter cannot request signing with a private key it does not control.

## 17. Idempotency and retries

Operations that create or mutate state must support idempotency.

Examples:

- Resource creation.
- Resource revision creation.
- Acknowledgment submission.
- Package import.
- Content-transfer completion.

For these methods:

1. The client supplies an idempotency key.
2. Core associates the key with the authenticated principal, method, and request hash.
3. A repeated identical request returns the original result.
4. A repeated key with different request content returns `CORE.API.IDEMPOTENCY_CONFLICT`.
5. Idempotency records are retained long enough to cover expected retry behavior.
6. Retrying must never create duplicate resource revisions or duplicate verified acknowledgments.

Initial idempotency retention: 24 hours minimum. Longer retention may be used for operations whose recovery characteristics require it.

Read-only methods do not require idempotency keys.

## 18. Timeouts and resource limits

Initial defaults:

| Operation | Default timeout |
|---|---:|
| Health and capability queries | 2 seconds |
| Resource metadata lookup | 3 seconds |
| Resource retrieval | 5 seconds |
| Rule evaluation | 5 seconds |
| Resource mutation | 10 seconds |
| Dependency resolution | 10 seconds |
| Package validation | 60 seconds |
| Backup and restore | Operation-specific |

These are initial client-facing limits, not permission to terminate an operation halfway through a database transaction.

For long-running operations:

- Return an operation ID.
- Provide a status-query mechanism.
- Permit safe cancellation where possible.
- Ensure cancellation does not leave partial active state.

Core must distinguish a request timeout from an operation failure. If a client times out after a mutation, it must query or retry with the same idempotency key rather than assume the operation failed.

## 19. Error registry

Initial error codes:

| Code | Meaning | Retryable |
|---|---|---|
| `CORE.API.INVALID_REQUEST` | Invalid envelope or parameters | No |
| `CORE.API.VERSION_UNSUPPORTED` | No compatible protocol version | No |
| `CORE.API.METHOD_NOT_FOUND` | Unknown method | No |
| `CORE.API.FEATURE_UNAVAILABLE` | Feature not supported | No |
| `CORE.API.MESSAGE_TOO_LARGE` | Request exceeds size limit | No |
| `CORE.API.AUTHENTICATION_FAILED` | Connection identity invalid | No |
| `CORE.API.AGENT_NOT_REGISTERED` | Agent instance not registered | No |
| `CORE.API.AGENT_REVOKED` | Agent registration revoked | No |
| `CORE.API.IDEMPOTENCY_CONFLICT` | Reused key with different request | No |
| `CORE.API.BUSY` | Temporary resource contention | Yes |
| `CORE.PERMISSION.DENIED` | Operation not authorized | No |
| `CORE.RESOURCE.NOT_FOUND` | Resource unavailable | No |
| `CORE.RESOURCE.REVISION_CONFLICT` | Expected revision mismatch | No |
| `CORE.RESOURCE.INVALID_CONTENT` | Resource failed validation | No |
| `CORE.RESOURCE.DEPENDENCY_FAILURE` | Required dependency unavailable | Conditional |
| `CORE.RULE.EVALUATION_INCOMPLETE` | Evaluation could not establish completeness | No |
| `CORE.POLICY.INVALID` | Active policy invalid | No |
| `CORE.POLICY.STALE` | Policy freshness deadline exceeded | No |
| `CORE.ACK.REQUIRED` | Required acknowledgment pending | No |
| `CORE.BLOB.MISSING` | Referenced content missing | No |
| `CORE.BLOB.CORRUPT` | Content verification failed | No |
| `CORE.TRANSFER.EXPIRED` | Transfer expired | No |
| `CORE.TRANSFER.INVALID_CHUNK` | Chunk invalid or out of order | Conditional |
| `CORE.PACKAGE.INVALID` | Package validation failed | No |
| `CORE.PACKAGE.UNTRUSTED` | Package lacks required trust | No |
| `CORE.PACKAGE.ACTIVATION_FAILED` | Package activation failed | Conditional |
| `CORE.DB.INTEGRITY_FAILURE` | Database integrity failure | No |
| `CORE.SYSTEM.DEGRADED` | Core is operating in a restricted state | Conditional |
| `CORE.SYSTEM.RECOVERY_REQUIRED` | Recovery is required | No |

An error's retryable flag must reflect whether retrying the same operation can reasonably succeed without changing its inputs or authorization.

## 20. Failure and enforcement behavior

The API must distinguish these states:

| Condition | Required behavior |
|---|---|
| Core unavailable | Adapter reports unavailable; no fabricated success |
| Authentication fails | Reject request |
| Agent registration revoked | Reject agent operations |
| Mandatory rule retrieval incomplete | Report incomplete; do not claim compliant context |
| Mandatory policy denies operation | Return denial |
| Required acknowledgment pending | Return blocking requirement |
| Optional resource unavailable | Continue only if policy permits |
| Required dependency unavailable | Return dependency failure |
| Invalid policy signature | Reject policy; preserve previous valid state if still valid |
| Dashboard unreachable | Continue according to last verified policy and freshness |
| Agent hook failure | Never report host enforcement success |
| Content transfer interrupted | Discard or resume only under verified transfer state |
| Database integrity failure | Enter degraded or recovery-required state |
| Audit write failure for protected operation | Do not commit protected operation |

Core must not silently convert a mandatory failure into an advisory result.

The adapter must separately report whether the host actually intercepted, blocked, or enforced the operation.

## 21. Cache rules

Adapters may cache non-sensitive resource content for performance, subject to Core's cache guidance.

They may not cache authorization decisions as durable grants.

Core maintains:

- `change_sequence`
- `policy_generation`
- `authorization_generation`

These values allow clients to detect invalidation.

A client must invalidate relevant cached information when:

- Resource revision changes.
- Resource lifecycle changes.
- Permission changes.
- Group membership changes.
- Trust changes.
- Policy changes.
- Agent registration changes.
- Resource quarantine or revocation occurs.

Security-sensitive checks must use current Core state.

A client must not use stale cached mandatory content as proof of current policy compliance.

## 22. API observability

Core should record:

- Request ID.
- Authenticated principal.
- Agent instance.
- Method.
- Start and completion time.
- Result code.
- Correlation ID.
- Relevant resource and policy identifiers.
- Execution duration.

Core must not log:

- Full prompts or conversations.
- Secret values.
- Private keys.
- API credentials.
- Arbitrary host application data.
- Complete resource content unless a separately authorized diagnostic explicitly requires it.

Diagnostic logging must not become an alternate mechanism for capturing user conversations.

## 23. Implementation package structure

Recommended Core implementation layout:

```text
synlibra-core/
├── cmd/
│   └── synlibra-core/
├── internal/
│   ├── api/
│   │   ├── protocol/
│   │   ├── handlers/
│   │   ├── schemas/
│   │   ├── errors/
│   │   └── versioning/
│   ├── ipc/
│   │   ├── windows/
│   │   ├── unix/
│   │   └── framing/
│   ├── identity/
│   ├── authorization/
│   ├── resources/
│   ├── rules/
│   ├── dependencies/
│   ├── policy/
│   ├── acknowledgments/
│   ├── audit/
│   ├── transfers/
│   ├── packages/
│   └── storage/
├── schemas/
│   └── api/
│       └── 1.0/
├── tests/
│   ├── protocol/
│   ├── authentication/
│   ├── authorization/
│   ├── resources/
│   ├── policy/
│   ├── transfers/
│   └── integration/
└── docs/
```

The implementation language and framework are determined by the Core project specification. This layout describes module boundaries, not a requirement to use a particular programming language.

## 24. Required automated tests

### Protocol

- Valid request and response.
- Invalid JSON.
- Duplicate JSON keys.
- Invalid message length.
- Oversized message.
- Unknown method.
- Unsupported protocol version.
- Missing required fields.
- Unknown security-sensitive fields.
- Multiple requests over one connection.
- Connection termination during message transfer.

### Authentication and registration

- Authorized local principal.
- Unauthorized local principal.
- Invalid peer credentials.
- Unregistered agent.
- Revoked agent.
- Agent belonging to another machine.
- Agent requesting unauthorized capabilities.
- Agent attempting to claim a higher capability level.
- Agent attempting to impersonate another principal.

### Resource operations

- Authorized resource retrieval.
- Unauthorized retrieval.
- Resource not found.
- Historical revision retrieval.
- Concurrent update conflict.
- Resource creation with invalid payload.
- Lifecycle transition rejection.
- Dependency resolution failure.
- Mandatory resource completeness.

### Policy and acknowledgments

- Valid active policy.
- Expired policy freshness.
- Invalid policy state.
- Pending acknowledgment.
- Verified acknowledgment.
- Unverified acknowledgment.
- Acknowledgment from unauthorized agent.
- Policy change invalidates cached results.

### Transfers

- Valid upload.
- Valid download.
- Invalid digest.
- Missing chunk.
- Duplicate chunk.
- Out-of-order chunk.
- Expired transfer.
- Unauthorized transfer access.
- Interrupted transfer cleanup.
- Transfer exceeding limits.

### Reliability

- Core restart.
- Client reconnect.
- Database busy condition.
- Audit insertion failure.
- Blob storage failure.
- IPC endpoint replacement attempt.
- Multiple simultaneous agent connections.
- Client timeout during mutation.
- Idempotent retry after uncertain result.
- Core recovery-required response.

## 25. Definition of done

The Core API is ready for agent integration when:

1. The local IPC endpoint works on each supported platform.
2. Peer authentication is implemented.
3. Protocol negotiation works.
4. Request and response schemas are versioned.
5. Agent registration and capability checks work.
6. Resource retrieval is authorized.
7. Rule evaluation returns explicit completeness and decision status.
8. Resource mutations enforce revision concurrency.
9. Policy state is exposed without exposing private trust material.
10. Acknowledgment verification distinguishes verified from unverified actions.
11. Content transfer is bounded and hash-verified.
12. Change tracking supports reliable cache invalidation.
13. Errors are stable and documented.
14. Idempotency prevents duplicate mutations.
15. The required tests pass.
16. No agent integration requires direct SQLite access.

---

## 26. First implementation assignment for the coding agent

This specification defines the full API contract, but the initial coding assignment must be narrower.

The first assignment is to implement the **Core IPC and persistence integration foundation**, not every API method.

### Included in the first assignment

1. Establish the project structure and build configuration.
2. Implement SQLite initialization and migrations using the database specification.
3. Implement Windows named-pipe IPC.
4. Implement Unix-domain-socket IPC for Linux and macOS.
5. Implement message framing and JSON validation.
6. Implement protocol negotiation.
7. Implement peer identity authentication.
8. Implement the stable request/response envelope.
9. Implement typed error responses.
10. Implement `system.health`.
11. Implement `system.capabilities`.
12. Implement resource metadata retrieval.
13. Implement resource creation and revision updates.
14. Implement change-sequence reporting.
15. Implement integration tests for multiple simultaneous local clients.

### Explicitly excluded from the first assignment

- Dashboard synchronization.
- Agent-specific adapters.
- Full rule-matching engine.
- Full authorization administration interface.
- Policy signing and enrollment workflows.
- Acknowledgment enforcement.
- Tool execution.
- Arbitrary script execution.
- Advanced semantic search.
- UI development.

The first assignment must use clearly defined interfaces for excluded subsystems rather than creating placeholder security behavior that could later be mistaken for real enforcement.

### Acceptance criteria

The first implementation is accepted when:

- Core starts and initializes its database.
- Core exposes the authenticated local IPC endpoint.
- A client can negotiate protocol version 1.0.
- A client can query health and capabilities.
- A client can create a resource.
- A client can retrieve the resource.
- A client can create a new immutable revision.
- Concurrent updates produce an explicit revision conflict.
- A second authorized client sees committed changes.
- Unauthorized local connections are rejected.
- Database restart preserves resources and revisions.
- The automated tests pass.
- The implementation contains no direct agent-to-database access.
- No excluded security feature is represented as implemented when it is not.

**This is the first assignment I would give the coding agent.** It establishes the actual application foundation while keeping unfinished policy and adapter behavior out of scope.

---

## 27. Specification dependencies

The following documents remain necessary before their corresponding features are implemented:

| Specification | Required before |
|---|---|
| Core Authorization Specification | Full permission management and protected administration |
| Core Matching and Rule Evaluation Specification | Production rule matching and conflict evaluation |
| Agent Integration Contract | Host adapters and lifecycle interception |
| Core Security and Threat Model | Production security sign-off |
| Dashboard Sync API Specification | Organizational enrollment and synchronization |
| Dashboard Data and API Specification | Dashboard implementation |
| Core Acceptance and Conformance Specification | Full product release |

The API contract is intentionally designed so these specifications can add detailed behavior without changing the fundamental IPC architecture.

**End of specification.**