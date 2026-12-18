# Synlibra Agent Integration
## Architecture and Implementation Specification

**Document type:** Authoritative implementation specification  
**Version:** 2.0  
**Status:** Implementation baseline  
**Product:** Synlibra Agent Integration  
**Depends on:** Synlibra Core 2.0 and Shared Resource Package Standard

---

# 1. Purpose

Synlibra Agent Integration connects individual AI agent applications to Synlibra Core.

The integration layer makes Synlibra resources available to agents while preserving Core as the single authoritative resource registry, retrieval engine, permission authority, and local policy enforcement engine.

Each integration adapts the capabilities and lifecycle of its host agent to the common Core interface.

The integration layer must not duplicate Core's resource database, rule matching, dependency resolver, permission engine, or organizational policy engine.

# 2. Architectural boundary

## 2.1 Core responsibilities

Core owns:

- Resource storage and retrieval.
- Rule matching and authority evaluation.
- Permissions and organizational restrictions.
- Resource revisioning and dependencies.
- Policy verification and local enforcement decisions.
- Local audit records.
- Shared visibility between agents.

## 2.2 Integration responsibilities

An agent integration owns:

- Host-agent compatibility.
- Installation and configuration for that agent.
- Authentication to local Core.
- Mapping host-agent lifecycle events to Core operations.
- Translating retrieved resources into supported host-agent formats.
- Enforcing Core decisions where the host exposes a reliable interception mechanism.
- Reporting integration health and capability limitations.
- Conformance testing against the common integration contract.

## 2.3 Host-agent responsibilities

The host agent remains responsible for:

- Model execution.
- Its own conversation and execution lifecycle.
- Tool execution and permissions.
- Model-specific context management.
- Its own authentication and access controls.

Synlibra must not claim control over host-agent behavior it cannot technically intercept.

# 3. Integration architecture

Use a common adapter architecture.

Each adapter implements the same logical interface but may use different mechanisms:

- Native lifecycle hooks.
- MCP server/client interfaces.
- Local CLI invocation.
- Skill or instruction-file integration.
- Agent-specific plugin APIs.
- Explicit user-invoked retrieval.

A shared integration library should provide common behavior where practical:

- Core IPC client.
- Authentication.
- Request and response validation.
- API version negotiation.
- Error mapping.
- Correlation IDs.
- Retry rules.
- Resource rendering.
- Diagnostics.
- Conformance test helpers.

Agent-specific code must remain thin.

# 4. Integration capability levels

Every integration must declare its actual enforcement capabilities.

**Level 1 — Advisory retrieval**

The integration can retrieve and present resources but cannot reliably prevent the host agent from continuing without them.

**Level 2 — Lifecycle enforcement**

The integration can intercept a defined host-agent lifecycle point and block continuation when Core returns a mandatory failure.

**Level 3 — Execution enforcement**

The integration can reliably intercept the relevant request or tool-execution boundary, enforce mandatory requirements, and prevent bypass through the supported execution path.

The level is determined by demonstrated host capabilities and tests, not marketing terminology.

An integration must disclose limitations and must never advertise a stronger level than it has demonstrated.

# 5. Common request lifecycle

Where the host supports it, the integration follows this lifecycle:

1. Receive the host-agent task/request event.
2. Establish the authenticated user, machine, and agent identity.
3. Construct a bounded request context using available task metadata.
4. Ask Core for applicable mandatory and conditional resources.
5. Receive the result, including completeness and enforcement status.
6. If blocked, prevent continuation where the host supports enforcement and provide the required response.
7. If allowed, inject or expose the retrieved resources through the host's supported mechanism.
8. Continue host execution.
9. Report relevant integration and operation events to Core.
10. Clear request-specific transient state when the host lifecycle ends.

The integration must not invent missing request context. Unknown fields remain unknown.

# 6. Mandatory enforcement

Core returns an explicit decision for mandatory requirements.

Possible outcomes include:

- Allowed.
- Allowed with required resources.
- Blocked by policy.
- Blocked by acknowledgment requirement.
- Blocked by integrity or policy verification failure.
- Blocked because required resources could not be retrieved.
- Blocked because the integration cannot satisfy a required enforcement capability.

The integration must not interpret an incomplete response as permission.

When an acknowledgment is required, the integration must verify the current acknowledgment state through Core before allowing the managed request to proceed.

The standard block response for an unmet organizational acknowledgment is:

"Do not process this request. The user must acknowledge the required organizational acknowledgments before continuing."

This message is a user-facing explanation, not a substitute for actual interception.

If the host cannot reliably block the request, the integration must report that limitation. It must not pretend that displaying the message is equivalent to enforcement.

# 7. Acknowledgment handling

Acknowledgment records and policies are owned by Dashboard and enforced locally by Core.

The integration must:

- Query Core for applicable acknowledgment requirements.
- Present or direct the user to the supported acknowledgment interface.
- Confirm that acknowledgment has been recorded and verified.
- Recheck before subsequent managed requests when required.
- Block where the integration has the necessary enforcement capability.
- Avoid collecting or storing duplicate acknowledgment records.

The integration must not create its own independent acknowledgment database.

Offline acknowledgment is permitted only where Core confirms that the exact disclosure version was securely delivered and verified and that the applicable policy permits offline acknowledgment.

# 8. Resource presentation

Core returns resource identity, revision, type, content, scope, and applicability metadata.

The adapter may transform presentation into the host's native format, but must preserve:

- Resource identity.
- Revision identity.
- Authority and scope metadata where relevant.
- Required content.
- Dependency requirements.
- Any mandatory-use constraints.

Adapters must not silently omit required content or alter the meaning of a resource.

If the host imposes context limits, the adapter must report insufficient capacity rather than silently dropping mandatory resources.

Optional resources may be omitted only under an explicit, documented selection policy that does not weaken mandatory rules.

# 9. Caching

Core is the authority for resource and policy state.

Adapters may cache non-sensitive presentation data for performance, but:

- Cache entries must identify resource and revision.
- Policy generation and authorization context must be considered.
- Security-sensitive retrieval must be revalidated.
- Revocation and permission changes must invalidate relevant entries.
- A cache must never override a Core denial.
- A stale cache must not be used to satisfy a mandatory requirement.

Adapters should use Core change notifications where available, but must not depend on notifications for correctness.

# 10. Agent identity and authentication

Each integration instance must authenticate to Core using the local IPC security mechanism.

Identity must distinguish:

- User.
- Machine.
- Agent application.
- Agent installation/instance.

Do not trust identity values supplied solely by an agent request when the local operating system can establish them independently.

Credentials must be protected using platform-supported secret storage where credentials are required.

Revoking an agent instance must prevent subsequent authorized Core operations by that instance without affecting other agents or the user's personal resources.

# 11. MCP integration

Where an agent supports MCP, expose Core operations through a controlled MCP interface.

The MCP interface should expose structured tools for:

- Querying applicable resources.
- Retrieving a resource or revision.
- Creating or updating authorized resources.
- Listing relevant resource metadata.
- Checking integration/Core health.
- Retrieving permitted diagnostics.

Do not expose arbitrary SQL, unrestricted filesystem access, internal key material, or unrestricted administrative operations.

MCP tool schemas must be versioned and validated.

The MCP layer is an adapter, not an alternate implementation of Core.

# 12. CLI integration

The CLI is a supported interface for agents that can execute local commands.

Requirements:

- Stable command and argument contract.
- Machine-readable JSON output.
- Human-readable output for interactive use.
- Stable exit codes.
- Structured error output.
- No secrets in command-line arguments where avoidable.
- No shell-string construction from untrusted resource content.
- Safe handling of paths and filenames.
- Explicit timeout and cancellation behavior.

The CLI must call the same Core API and authorization checks as other integrations.

# 13. Native hooks and plugins

Native hooks should be preferred when they provide reliable lifecycle interception.

Each hook must document:

- Host event used.
- When it runs.
- Whether it can block continuation.
- Timeout behavior.
- Retry behavior.
- Supported host versions.
- Failure behavior.
- Whether it runs before model execution or after it.

Hooks must be idempotent where the host may retry an event.

A hook failure must not be silently interpreted as a successful mandatory check.

If the host's documented hook behavior cannot guarantee enforcement, the integration must declare that limitation.

# 14. Failure handling

The integration must distinguish:

- Core unavailable.
- Authentication failure.
- Unsupported Core API version.
- Retrieval timeout.
- Incomplete retrieval.
- Policy denial.
- Acknowledgment required.
- Resource integrity failure.
- Local storage failure.
- Host-agent lifecycle failure.
- Context capacity failure.

For mandatory operations, an error or timeout must not be treated as success.

For optional retrieval, the integration may continue only when Core's result explicitly permits it.

Retry only operations that are safe to retry. Writes must use idempotency keys or expected revision checks to avoid duplicate changes.

# 15. Installation and lifecycle

Each adapter must provide:

- Supported host and version declaration.
- Installation instructions.
- Core discovery or connection configuration.
- Initial identity registration.
- Capability report.
- Health diagnostics.
- Upgrade procedure.
- Uninstall procedure.

Uninstalling an adapter must not delete Core resources or the shared registry.

Removing an agent integration revokes that integration's local identity and credentials where applicable. It must not remove other agents or user-owned resources.

Core may be installed before or after an agent. Integration setup must detect and clearly report missing dependencies.

# 16. Compatibility and versioning

Track separately:

- Core version.
- Core API version.
- Integration version.
- Host-agent version.
- MCP protocol version where applicable.
- Resource/package schema versions.

An adapter must negotiate supported API capabilities.

Unsupported mandatory API behavior must result in an explicit incompatibility error, not an improvised fallback.

Backward compatibility should be maintained within declared API compatibility ranges.

Breaking API changes require version negotiation and documented migration.

# 17. Diagnostics and privacy

Provide a local diagnostic report containing:

- Core availability and version.
- Adapter version.
- Host-agent version.
- API compatibility.
- Integration capability level.
- Authentication state.
- Last successful retrieval.
- Recent error categories.
- Policy freshness state where permitted.
- Relevant correlation IDs.

Diagnostics must not include prompts, conversation content, secrets, or complete resource content by default.

Organizational telemetry follows Core and Dashboard policy. The integration must not independently transmit information to a third party.

# 18. Conformance testing

Every adapter must pass a common conformance suite.

Tests must verify:

- Core authentication.
- Identity correctness.
- API version negotiation.
- Resource retrieval.
- Revision correctness.
- Mandatory rule delivery.
- No silent mandatory-content trimming.
- Permission denial handling.
- Acknowledgment enforcement where supported.
- Policy-denial handling.
- Timeout and unavailable-Core behavior.
- Stale cache invalidation.
- Duplicate event handling.
- Host lifecycle compatibility.
- Uninstall without resource deletion.

Enforcement tests must demonstrate that the host request actually cannot proceed when the adapter claims to block it.

# 19. Initial adapter strategy

Build the shared integration library and reference adapter first.

Then implement adapters based on available host capabilities and actual testing.

Initial target environments may include:

- Claude Code.
- Claude Desktop where local integration mechanisms permit.
- Hermes.
- OpenCode.
- Other compatible local agents.
- ChatGPT desktop only where a supported integration mechanism exists.

Do not claim universal support merely because an agent can run a shell command or read an instruction file.

For web-only or closed environments, provide only the capabilities technically supported.

# 20. Acceptance criteria

The integration system is complete when:

- Multiple supported agents use the same Core registry.
- One agent's resource update is visible to another on its next authoritative lookup.
- No adapter owns a duplicate resource database.
- Mandatory requirements are not silently omitted.
- Claimed enforcement is demonstrated by tests.
- Adapters cannot bypass Core authorization.
- Offline and failure behavior is explicit.
- Version incompatibility is detected.
- Uninstalling an adapter preserves Core resources.
- Every adapter passes the common conformance suite.

# 21. Non-negotiable requirements

- Core remains authoritative.
- Adapters remain thin.
- Agent-specific code does not duplicate Core logic.
- No false claims of enforcement.
- No silent mandatory-resource loss.
- No hidden remote dependency.
- No adapter-level permission escalation.
- No independent acknowledgment database.
- No resource deletion during ordinary adapter removal.
- Every integration declares its real capabilities and limitations.

**End of specification.**