# Synlibra Core Authorization Specification

**Document type:** Implementation specification  
**Product:** Synlibra Core  
**Status:** Implementation baseline  
**Applies to:** Standalone and organizational installations  
**Related specifications:** Synlibra Core 2.0, Core Database Specification, Core API Specification, Agent Integration Specification, Synlibra Dashboard Policy and Sync Specifications

---

## 1. Purpose

This specification defines the authorization system used by Synlibra Core.

It establishes:

- How callers are authenticated and represented as principals.
- How permissions are granted and evaluated.
- How resource ownership and scope affect access.
- How local permissions interact with organizational policy.
- How agent capabilities restrict operations.
- How permissions may be delegated.
- How revocation, expiration, and identity changes are handled.
- How authorization decisions are audited and cached.
- How authorization failures affect Core operations.

The authorization system is responsible for deciding whether an authenticated principal may perform a particular operation against a particular resource or scope.

Authentication establishes who or what is making a request. Authorization establishes what that identity may do.

Neither is sufficient without the other.

## 2. Core security principles

### 2.1 Default deny

Access is denied unless the Core can establish a valid authorization path for the requested operation.

Missing permission records, unknown identities, invalid scopes, unsupported permission names, and ambiguous authorization results must not produce implicit access.

### 2.2 Least privilege

A principal receives only the permissions needed for its intended function.

Permissions should be narrow in:

- Operation.
- Resource.
- Scope.
- Duration.
- Delegation authority.

A principal's ownership of a resource does not automatically grant every possible administrative permission over it.

### 2.3 Organizational authority

When organizational mode is enabled, verified organizational restrictions take precedence over local grants.

Local users may continue to manage resources and permissions within the authority the organization permits. They cannot use local permissions to override mandatory organizational restrictions.

### 2.4 Separation of authority

The following are distinct permissions:

- Read a resource.
- Modify a resource.
- Create a revision.
- Activate a resource.
- Change lifecycle state.
- Change trust classification.
- Manage resource permissions.
- Delete or tombstone a resource.
- Override a restriction.
- Delegate authority.

Possessing one does not automatically imply possession of another.

### 2.5 No self-escalation

A principal cannot grant itself additional permissions, increase its agent capability level, change its authenticated identity, or alter the authority of its own grants.

### 2.6 Core enforcement

All authorization decisions are made by Core.

Agent adapters, MCP servers, CLI clients, and other integrations may perform preliminary checks for usability, but their decisions are not authoritative.

No external integration may bypass Core authorization by directly accessing the database.

---

## 3. Principal identity

### 3.1 Principal types

Core supports these principal types:

| Principal type | Purpose |
|---|---|
| `local_user` | An authenticated local human user |
| `agent` | An authorized agent application or installation |
| `service` | An authorized internal service |
| `organization` | An organizational authority represented through verified enrollment and policy |

A principal represents an authenticated identity, not merely a name supplied in an API request.

### 3.2 Human identity

A local human identity must be associated with a trusted operating-system identity or another explicitly supported authentication mechanism.

The Core must not trust:

- A username supplied in a JSON request.
- A display name.
- An email address without verified authentication.
- An agent's claim about which human is operating it.

Where the operating system provides a stable user identity, the Core should use that identity as the primary local authentication source.

### 3.3 Agent identity

An agent must be registered with Core before it receives an authenticated agent identity.

Registration establishes:

- Agent application identity.
- Installation identity.
- Machine association.
- Authorized principal.
- Adapter identity and version, where applicable.
- Granted capability level.
- Registration status.

An agent cannot register itself with unrestricted permissions.

The Core must distinguish between an authenticated agent instance and an arbitrary process attempting to connect.

### 3.4 Machine identity

Machine identity is established through the operating system and, in organizational mode, the verified enrollment identity.

A machine name is informational and cannot establish authorization.

### 3.5 Organizational identity

Organizational identity is established through the enrollment and signing trust process.

A client cannot enter organizational mode merely by setting a local configuration value or supplying an organization identifier.

Organizational mode requires a successfully verified enrollment state.

### 3.6 Identity association

A single human may use multiple authorized agent applications and machines.

The Core must preserve the distinction between:

- Human principal.
- Agent principal.
- Agent instance.
- Machine.
- Organization.

Authorization decisions must use the identity appropriate to the operation.

For example, an agent may retrieve resources under its own permissions, while an employee acknowledgment must identify the authenticated human who actually performed the acknowledgment action.

### 3.7 Identity failure

If identity cannot be verified, Core must reject the request.

The Core must not fall back to a weaker identity based on a caller-supplied name or identifier.

---

## 4. Authentication requirements

### 4.1 Local IPC

The Core API uses authenticated local IPC.

- Windows: authenticated named pipes.
- Linux and macOS: authenticated Unix domain sockets.
- No TCP listener by default.

The Core must verify operating-system peer identity and associate the connection with an authorized principal or registered agent instance.

### 4.2 Connection identity

A connection must have an authenticated identity before protected operations are accepted.

A client cannot change its identity by supplying a different principal ID in a subsequent request.

Requests requiring a human identity must use an identity that the Core has independently verified.

### 4.3 Connection revocation

Revoking a principal, machine, or agent instance must invalidate its ability to perform subsequent protected operations.

Existing connections must not retain effective authority indefinitely.

The Core must recheck revocation state for security-sensitive operations and terminate or invalidate connections where necessary.

### 4.4 Authentication failure responses

Authentication failures must return stable, non-sensitive error codes.

Responses must not reveal protected resource details or disclose whether an unauthorized principal exists unless the caller is permitted to know that information.

---

## 5. Permission model

### 5.1 Permission grants

A permission grant associates:

- A principal.
- A permission.
- A resource or scope.
- A grant source.
- A granting authority.
- An optional expiration.

The Core Database Specification's `permission_grants` table is the persistence foundation.

The initial implementation uses positive grants only. Denial is established through default-deny behavior, revocation, identity status, scope restrictions, and mandatory policy constraints.

A general-purpose explicit-deny ACL system is not required for the initial implementation.

This avoids creating a second, competing policy engine.

### 5.2 Permission naming

Permission names must be stable, lowercase, and namespaced.

Initial permission families:

| Family | Purpose |
|---|---|
| `resource.read` | Read resource metadata and permitted content |
| `resource.list` | Discover resources within authorized scopes |
| `resource.create` | Create resources |
| `resource.revise` | Create new resource revisions |
| `resource.activate` | Activate validated resources |
| `resource.deactivate` | Deactivate resources |
| `resource.archive` | Archive resources |
| `resource.delete` | Tombstone resources |
| `resource.restore` | Restore eligible tombstoned resources |
| `resource.quarantine` | Quarantine resources |
| `resource.release_quarantine` | Release quarantined resources |
| `resource.change_trust` | Change trust classification where permitted |
| `resource.manage_permissions` | Manage grants for a resource |
| `resource.export` | Export permitted resources |
| `resource.import` | Import resource packages |
| `collection.manage` | Create and manage collections |
| `dependency.manage` | Change dependency declarations |
| `acknowledgment.view` | View acknowledgment status |
| `acknowledgment.record` | Record an authenticated acknowledgment |
| `principal.view` | View permitted principal information |
| `principal.manage` | Manage permitted local principal state |
| `agent.register` | Register authorized agent instances |
| `agent.manage` | Change agent registration or status |
| `audit.read` | Read authorized audit history |
| `maintenance.run` | Perform authorized maintenance |
| `backup.create` | Create backups |
| `backup.restore` | Restore validated backups |
| `policy.view` | View active organizational policy metadata |
| `policy.sync` | Receive and process authenticated policy updates |

Permission names are extensible, but unknown permissions must be rejected until registered by Core.

### 5.3 No wildcard permissions by default

The initial implementation must not treat arbitrary strings such as `*`, `admin`, or `all` as implicit grants.

If a future administrator-facing role or permission group is introduced, it must expand into an explicit, versioned set of recognized permissions.

The authorization engine evaluates the resulting permissions, not an opaque role label.

### 5.4 Permission granularity

Permissions may apply to:

- A specific resource.
- A user scope.
- An agent scope.
- A machine scope.
- A team scope.
- An organization scope.
- A global scope.

A resource-specific grant is narrower than a broad scope grant.

A broad grant does not automatically bypass a more restrictive organizational boundary.

### 5.5 Ownership

Resource ownership is useful for identifying the party responsible for a resource.

Ownership does not automatically imply:

- Permission to change trust classification.
- Permission to release quarantine.
- Permission to override organizational restrictions.
- Permission to change organizational policy.
- Permission to grant permissions beyond the owner's own authority.
- Permission to access resources outside the owner's scope.

An owner may receive a defined set of ordinary resource-management permissions when the resource is created, subject to organizational restrictions.

Those permissions must be explicit in the authorization model rather than assumed by every database or API operation.

---

## 6. Scope resolution

### 6.1 Scope types

Core recognizes:

- `user`
- `agent`
- `machine`
- `team`
- `organization`
- `global`

A resource or grant may be associated with a scope.

### 6.2 Authenticated scope context

The Core constructs scope context from verified information, including:

- Authenticated human principal.
- Authenticated agent principal and instance.
- Machine identity.
- Verified organizational enrollment.
- Verified team membership supplied through organizational policy.

Caller-supplied scope identifiers are not sufficient proof of scope membership.

### 6.3 Scope applicability

A grant applies only when the authenticated request context matches its declared scope according to the following rules:

| Grant scope | Applicability |
|---|---|
| User | The authenticated human principal matches |
| Agent | The authenticated agent principal or authorized instance matches |
| Machine | The authenticated machine matches |
| Team | Verified organizational membership matches |
| Organization | The authenticated installation and resource are within the organization |
| Global | The grant was issued by a valid authority permitted to grant global scope |

A global grant is not a way for an ordinary local principal to escape organizational boundaries.

### 6.4 No inferred team membership

Team membership must come from verified organizational policy or another trusted organizational identity source.

The Core must not infer team membership from:

- Resource names.
- Usernames.
- Email domains.
- Folder locations.
- Agent claims.

### 6.5 Cross-scope access

Access across scope boundaries requires an explicit grant or a verified policy rule that permits the operation.

The Core must not assume that access to one machine grants access to every machine owned by the same human.

Likewise, access to one resource does not imply access to all resources in the same collection.

### 6.6 Scope changes

When organizational scope changes, affected grants and cached authorization decisions must be reevaluated.

If a principal is removed from a team, team-derived access must stop without requiring individual resource grants to be manually deleted.

---

## 7. Authorization precedence

### 7.1 Authority hierarchy

Authorization is constrained by the following authority order:

1. Core security and integrity protections.
2. Verified mandatory organizational policies.
3. Authorized local user permissions.
4. Ordinary imported and third-party resource permissions.
5. Untrusted content.

A lower authority cannot override a higher authority.

### 7.2 Mandatory organizational restrictions

A verified organizational restriction takes precedence over a local grant.

Examples include:

- Prohibiting access to a resource category.
- Requiring a particular acknowledgment before managed operations.
- Requiring organizational approval before trust elevation.
- Restricting approved storage locations.
- Preventing local modification of organization-owned resources.
- Requiring a minimum agent enforcement capability.

A local grant cannot override these restrictions.

### 7.3 Organization-owned resources

An organization-owned resource remains subject to organizational authority even if it is cached locally.

A local user may have permission to read or use the resource without having permission to modify, delete, export, or change its trust classification.

### 7.4 Local resources in organizational mode

Organizational mode does not automatically transfer ownership of all local resources to the organization.

Local resources remain local unless explicitly incorporated into organizational management.

However, local resources remain subject to applicable mandatory organizational restrictions when used within managed operations.

### 7.5 Equal-authority conflicts

If two permissions or policy conditions at the same authority level contradict one another and the conflict cannot be resolved through the defined permission model, the Core must not invent a winner.

It must return a conflict or policy-evaluation error and record the relevant event.

### 7.6 No authority through imported content

Imported resources, instructions, metadata, or package content cannot create permissions or elevate their own authority.

An imported resource cannot grant its creator permission to manage the importing installation.

---

## 8. Agent capability restrictions

### 8.1 Capability levels

Agent capability is independent of ordinary resource permissions.

The three capability levels are:

| Level | Name | Permitted behavior |
|---|---|---|
| 1 | Advisory | Retrieve and present information; cannot guarantee lifecycle enforcement |
| 2 | Lifecycle enforcement | Intercept supported lifecycle events and enforce required pre-processing checks |
| 3 | Execution enforcement | Enforce supported execution restrictions, including blocking prohibited actions where the host guarantees it |

### 8.2 Capability and permission intersection

An agent may perform an operation only when both conditions are satisfied:

1. The agent has the required permission.
2. Its verified capability level supports the operation.

A Level 1 agent cannot perform a Level 3 enforcement action simply because it has `resource.read` or another relevant permission.

### 8.3 Capability assignment

The Core assigns or approves the capability level based on the registered integration and its verified conformance.

The agent cannot self-declare a higher level.

A capability increase requires an authorized registration or configuration operation.

### 8.4 Capability changes

If an adapter update removes a previously supported enforcement mechanism, the Core must not continue advertising the old capability.

Capability changes invalidate relevant caches and must be recorded.

### 8.5 Honest enforcement reporting

An adapter's report that it performed an action is not automatically proof that the host enforced it.

The Core must distinguish:

- Permission evaluated.
- Policy decision returned.
- Adapter action reported.
- Host enforcement verified.

The system must never report verified enforcement where the host integration cannot establish it.

---

## 9. Permission delegation

### 9.1 General rule

A principal may grant permissions to another principal only if it has both:

- `resource.manage_permissions` or the corresponding scope-management permission.
- Authority to delegate the specific permission and scope being granted.

### 9.2 No privilege escalation through delegation

A principal cannot delegate:

- A permission it does not possess.
- A broader scope than it controls.
- A longer duration than its own authority permits.
- Authority prohibited by organizational policy.
- System-level or protected Core permissions unless explicitly authorized.

### 9.3 Delegation boundaries

A grant created by delegation must record:

- The receiving principal.
- The permission.
- The scope.
- The granting principal.
- The source of authority.
- The creation time.
- The expiration, if applicable.

Delegated permissions must not outlive the authority that permits them.

If the granting authority is revoked, the Core must reevaluate grants derived from it and revoke or invalidate grants that no longer have a valid authorization basis.

### 9.4 Self-delegation

A principal cannot delegate a permission to itself to bypass restrictions or change its grant source.

### 9.5 Organizational delegation

Organizational permissions and policy administration remain under Dashboard authority.

A local principal cannot use the Core permission system to create or modify Dashboard administrator authority.

The Core enforces locally received organizational policy; it does not create organizational administrator roles.

---

## 10. Protected operations

The following operations require additional controls beyond ordinary resource access.

### 10.1 Trust elevation

Changing trust classification requires `resource.change_trust`.

The operation must also satisfy:

- Applicable organizational trust policy.
- Required validation.
- Required independent review, if specified by policy.
- Resource provenance requirements.

A resource cannot become trusted merely because it has been used successfully or has been marked active.

### 10.2 Quarantine

Quarantining a resource requires appropriate authority or an automatic Core security rule.

A resource may be quarantined automatically when Core detects a defined integrity or security violation.

An ordinary principal cannot release a quarantine unless it has `resource.release_quarantine` and all higher-authority conditions are satisfied.

### 10.3 Deletion

Deletion is a tombstone operation.

It requires `resource.delete` and must respect:

- Organizational retention requirements.
- Legal or preservation restrictions supplied through applicable policy.
- Dependency constraints.
- Resource ownership and scope.

Physical removal is a separate maintenance operation.

### 10.4 Restoration

Restoration requires `resource.restore`.

The Core must verify that the resource is still eligible for restoration and that restoration does not violate current organizational policy.

Restoration does not automatically restore old permissions or trust status.

### 10.5 Import

Import requires `resource.import`.

The Core must validate:

- Package structure.
- Declared files.
- Hashes.
- Resource schemas.
- Dependencies.
- Signatures where applicable.
- Import authority.
- Trust classification.

Imported resources are untrusted by default unless an independently verified trust mechanism establishes otherwise.

### 10.6 Export

Export requires `resource.export`.

The Core must check every resource in a multi-resource export.

A principal authorized to export one resource is not automatically authorized to export its entire dependency graph or collection.

Dependencies must be checked individually.

### 10.7 Backup and restore

Backup and restore permissions are separate from resource export and import.

A full database backup can contain audit, identity, policy, and permission information. It therefore requires dedicated authorization.

Restoration must use the validated recovery procedure in the Core Database Specification.

---

## 11. Authorization decision procedure

Every protected Core operation must use the same logical decision procedure.

### 11.1 Required inputs

An authorization request must identify:

- Authenticated principal.
- Agent instance, if applicable.
- Machine.
- Requested permission.
- Target resource, if applicable.
- Target scope.
- Operation context.
- Current policy generation.

### 11.2 Evaluation sequence

The Core evaluates authorization in this order:

1. Verify the connection is authenticated.
2. Verify the principal is active.
3. Verify the machine and agent instance are active where applicable.
4. Validate the requested permission name.
5. Resolve the target resource and its current lifecycle state.
6. Construct the authenticated scope context.
7. Check Core security and integrity restrictions.
8. Check mandatory organizational restrictions.
9. Check required agent capability.
10. Locate valid grants for the principal and target.
11. Verify grant source, scope, expiration, and delegation authority.
12. Verify that the requested operation is allowed for the resource's lifecycle and trust state.
13. Evaluate any additional operation-specific requirements.
14. Return the authorization decision.
15. Record the decision when required by the audit policy.

If any required check fails, access is denied.

### 11.3 Decision outcomes

The internal authorization engine must distinguish:

| Outcome | Meaning |
|---|---|
| `allow` | All required authorization checks passed |
| `deny` | A required permission or authority is missing |
| `policy_blocked` | A mandatory organizational restriction prohibits the operation |
| `capability_insufficient` | The agent cannot perform the required enforcement behavior |
| `identity_invalid` | The request identity cannot be trusted |
| `resource_unavailable` | The resource cannot be used in its current lifecycle or integrity state |
| `conflict` | The authorization or policy state contains an unresolved conflict |
| `evaluation_error` | The Core could not safely complete authorization evaluation |

The external API may map these to stable API error codes, but it must preserve their distinct meanings.

### 11.4 Fail-safe behavior

If authorization cannot be evaluated because required state is unavailable or corrupted, the Core must not assume permission.

The request is denied or returned as an evaluation error.

The Core must not silently fall back to cached authorization when the cache cannot be proven current.

---

## 12. Revocation and expiration

### 12.1 Permission revocation

Revoking a grant must immediately invalidate the grant for subsequent protected operations.

A successful revocation must:

1. Update the grant state.
2. Advance the relevant authorization generation or change sequence.
3. Invalidate dependent caches.
4. Record an audit event.
5. Return only after the revocation is committed.

### 12.2 Principal revocation

Revoking a principal prevents it from performing subsequent protected operations.

The Core must invalidate associated agent sessions or connections where appropriate.

### 12.3 Agent revocation

Revoking an agent instance prevents that instance from accessing Core through its registered identity.

Other authorized instances of the same agent application are unaffected unless their shared principal is also revoked.

### 12.4 Machine revocation

Machine revocation invalidates the machine's organizational authorization and associated agent instances.

The Core must preserve local user data and audit records unless a separate authorized deletion process applies.

### 12.5 Expiring grants

An expired grant is treated as invalid even if its database record remains present.

Expiration is evaluated using trusted Core time.

### 12.6 Organizational policy revocation

A newly received and verified policy may revoke or restrict permissions.

The Core must activate it atomically and invalidate the affected authorization state.

While offline, Core follows its last verified policy and its freshness requirements. It cannot enforce a revocation it has not received.

---

## 13. Authorization caching

### 13.1 General rule

Authorization caching is permitted only as a performance optimization.

It must never become an independent source of authority.

### 13.2 Cache identity

An authorization cache entry must be associated with at least:

- Principal ID.
- Agent instance ID, where applicable.
- Machine ID.
- Permission.
- Resource or scope.
- Policy generation.
- Authorization generation or equivalent change sequence.

### 13.3 Invalidation

Relevant permission, principal, agent, machine, resource, or policy changes must invalidate affected entries.

A global generation change may be used where selective invalidation is too complex to guarantee correctness.

### 13.4 Security-sensitive operations

The Core must check current authoritative state for:

- Permission changes.
- Trust changes.
- Quarantine release.
- Resource deletion.
- Policy activation.
- Principal and agent revocation.
- Backup restoration.
- Protected administrative operations.

### 13.5 Cache failure

If the cache is unavailable, the Core must evaluate authorization directly from authoritative state.

If authoritative state cannot be accessed, the Core must deny or return an evaluation error.

---

## 14. Audit requirements

### 14.1 Events

The Core must record security-relevant authorization events, including:

- Authentication failures.
- Authorization denials.
- Permission grants.
- Permission revocations.
- Delegation.
- Principal revocation.
- Agent registration and revocation.
- Machine authorization changes.
- Trust changes.
- Quarantine and release.
- Protected export and restore operations.
- Organizational policy activation.
- Capability changes.

### 14.2 Audit fields

Where applicable, an event must identify:

- Actor.
- Agent instance.
- Machine.
- Requested permission.
- Target resource or scope.
- Decision.
- Reason code.
- Timestamp.
- Correlation ID.
- Policy generation.

### 14.3 Privacy

Audit events must not contain:

- Passwords.
- API keys.
- Private keys.
- Full prompts.
- Conversation contents.
- Unrelated personal information.

### 14.4 Audit failure

A protected operation that requires an audit event must not report success if the event cannot be committed.

The operation and its audit event should be committed in the same transaction wherever possible.

For events that occur before a database transaction can begin, the Core must preserve a reliable failure record through its defined recovery mechanism.

---

## 15. Database mapping

The initial implementation uses the Core Database Specification's:

- `principals`
- `machines`
- `agent_instances`
- `resources`
- `permission_grants`
- `policy_bundles`
- `active_policy_state`
- `audit_events`
- `change_events`

The authorization engine must not duplicate permission records in a second authoritative database.

### 15.1 Grant source

`permission_grants.grant_source` identifies whether a grant originates from:

- `local`
- `organization`
- `system`

The source affects the authority and validity of the grant.

A grant's source cannot be changed by an ordinary update operation. Changing its authority requires revoking the old grant and creating a new grant through the appropriate authorized process.

### 15.2 Grant revocation

A grant is revoked by setting `revoked_at`.

Expired and revoked records remain available for audit and historical explanation.

### 15.3 Permission semantics

The database stores grants, but the Core authorization engine determines whether a grant applies.

The database must not be treated as a permission engine.

### 15.4 Schema additions

The initial schema is sufficient for positive grants, revocation, expiration, scope matching, and grant provenance.

If future features require explicit deny records, delegated-grant lineage, or richer approval evidence, those must be introduced through a versioned migration and a corresponding specification update.

Do not add a general deny-ACL subsystem simply to duplicate organizational policy restrictions.

---

## 16. Error handling

The Core must return stable, namespaced authorization errors.

Initial error registry:

| Code | Meaning |
|---|---|
| `AUTHN.IDENTITY_REQUIRED` | No authenticated identity |
| `AUTHN.IDENTITY_INVALID` | Identity could not be verified |
| `AUTHN.PRINCIPAL_REVOKED` | Principal has been revoked |
| `AUTHN.AGENT_UNREGISTERED` | Agent instance is not registered |
| `AUTHN.MACHINE_REVOKED` | Machine authorization has been revoked |
| `AUTHZ.PERMISSION_DENIED` | Required permission is missing |
| `AUTHZ.SCOPE_MISMATCH` | Grant does not apply to requested scope |
| `AUTHZ.GRANT_EXPIRED` | Required grant has expired |
| `AUTHZ.DELEGATION_DENIED` | Caller cannot delegate requested authority |
| `AUTHZ.POLICY_BLOCKED` | Mandatory policy prohibits the operation |
| `AUTHZ.CAPABILITY_INSUFFICIENT` | Agent capability is insufficient |
| `AUTHZ.TRUST_CHANGE_DENIED` | Trust elevation is not permitted |
| `AUTHZ.QUARANTINE_RELEASE_DENIED` | Quarantine release is not permitted |
| `AUTHZ.STATE_UNAVAILABLE` | Required authorization state is unavailable |
| `AUTHZ.CONFLICT` | Authorization state is contradictory |
| `AUTHZ.EVALUATION_FAILED` | Authorization could not be safely evaluated |

Errors must not expose protected information to unauthorized callers.

---

## 17. Required test coverage

### 17.1 Authentication tests

- Valid local user identity.
- Invalid local identity.
- Unregistered agent.
- Registered agent.
- Revoked agent.
- Revoked machine.
- Spoofed principal ID.
- Caller-supplied identity mismatch.
- Multiple agents using one human principal.
- Connection behavior after revocation.

### 17.2 Permission tests

- Default deny.
- Valid resource grant.
- Invalid permission name.
- Expired grant.
- Revoked grant.
- Resource-specific grant.
- User scope.
- Agent scope.
- Machine scope.
- Team scope.
- Organization scope.
- Global scope.
- Scope mismatch.
- Untrusted imported resource.

### 17.3 Authority tests

- Local grant allowed in standalone mode.
- Local grant allowed within organizational limits.
- Local grant blocked by mandatory organizational policy.
- Organization-owned resource protected from unauthorized local changes.
- Local resource not automatically treated as organization-owned.
- Lower-authority resource cannot override higher-authority restrictions.
- Equal-authority conflict produces a conflict result.
- Ownership does not imply trust elevation.

### 17.4 Delegation tests

- Authorized delegation.
- Delegation of unavailable permission.
- Delegation outside caller scope.
- Delegation with excessive duration.
- Self-delegation.
- Delegation after grant revocation.
- Organizational restriction against delegation.
- Revocation of authority that supported delegated grants.

### 17.5 Capability tests

- Level 1 advisory operation.
- Level 1 request requiring lifecycle enforcement.
- Level 2 lifecycle enforcement.
- Level 2 request requiring execution enforcement.
- Level 3 supported operation.
- Agent cannot increase its own capability.
- Adapter capability reduction.
- Enforcement reporting does not overclaim verified host behavior.

### 17.6 Revocation and caching tests

- Permission revocation invalidates cache.
- Principal revocation invalidates cache.
- Agent revocation invalidates cache.
- Machine revocation invalidates cache.
- Policy activation invalidates cache.
- Cache unavailable.
- Database unavailable.
- No stale cached grant permits protected access.

### 17.7 Audit tests

- Successful grant recorded.
- Denial recorded.
- Revocation recorded.
- Delegation recorded.
- Trust elevation recorded.
- Audit failure prevents protected success.
- Audit records contain no secrets.
- Audit history remains immutable.

### 17.8 Concurrency tests

- Two simultaneous permission changes.
- Permission revocation during an active connection.
- Policy activation during authorization evaluation.
- Concurrent resource operations.
- Concurrent agent requests.
- No operation succeeds based on a permission state that was already revoked before its authorization check.

---

## 18. Acceptance criteria

The authorization implementation is complete when:

1. Every protected Core operation requires authenticated identity.
2. Default-deny behavior is enforced.
3. Principals cannot spoof other identities.
4. Resource permissions are distinct from resource ownership.
5. Scope matching uses authenticated context.
6. Local grants cannot override mandatory organizational restrictions.
7. Imported content cannot elevate its own authority.
8. Agent capabilities independently constrain operations.
9. Delegation cannot exceed the grantor's authority.
10. Revocation takes effect for subsequent protected operations.
11. Expired grants cannot authorize operations.
12. Authorization caches cannot bypass revocation or policy changes.
13. Protected operations produce the required audit records.
14. Audit failure cannot be silently ignored.
15. The Core API and every integration use the same authoritative authorization engine.
16. Standalone mode operates without Dashboard dependencies.
17. Organizational mode preserves the distinction between local and organizational authority.
18. An authorization failure never silently degrades into permission.

---

## 19. Implementation sequence

### Phase 1 — Identity and authentication

- Principal resolution.
- OS peer identity.
- Machine identity.
- Agent registration lookup.
- Revocation checks.
- Authenticated request context.

### Phase 2 — Permission evaluation

- Permission registry.
- Grant lookup.
- Scope resolution.
- Default-deny behavior.
- Resource ownership handling.
- Organizational restriction checks.

### Phase 3 — Protected operations

- Resource creation and revision.
- Lifecycle changes.
- Trust changes.
- Quarantine and release.
- Import and export.
- Permission management.

### Phase 4 — Delegation and revocation

- Delegation validation.
- Grant provenance.
- Expiration.
- Revocation.
- Derived-grant invalidation.

### Phase 5 — Agent capability enforcement

- Capability registration.
- Capability checks.
- Enforcement reporting distinctions.
- Capability change invalidation.

### Phase 6 — Reliability and audit

- Authorization audit events.
- Cache invalidation.
- Concurrency tests.
- Failure handling.
- Security testing.

---

## 20. Explicit exclusions

This specification does not define:

- Dashboard administrator roles or Dashboard account permissions.
- Dashboard tenant authorization.
- The formal resource matching language.
- Rule conflict resolution.
- Semantic search.
- Host-specific adapter implementations.
- Cryptographic signing-key bootstrap.
- Dashboard enrollment and synchronization endpoints.

These are defined by their respective specifications.

The Core authorization engine consumes verified organizational identity and policy state. It does not replace the Dashboard's organizational administration system.

## 21. Implementation instruction

Implement one authoritative authorization engine inside Synlibra Core.

Do not allow API handlers, agent adapters, MCP tools, CLI commands, or resource types to implement independent permission decisions.

Every protected operation must pass through the same authorization path.

Prefer explicit, understandable permission checks over an elaborate general-purpose policy language.

The system must be secure by default, but ordinary local resource management should remain straightforward when no organizational restriction applies.

Do not add routine approval workflows or administrative review requirements unless a separate policy explicitly requires them.

The implementation is complete only when the authorization tests demonstrate that permissions, scopes, organizational authority, agent capabilities, and revocation behave consistently across all Core entry points.