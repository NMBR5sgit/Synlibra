# Specification Reconciliation

Handoff §18 requires that conflicts between specs be resolved explicitly, not
silently. Each entry lists the conflict, the decision and the reason. Specs
are cited by short name:

- DB = Core Database Specification
- AUTHZ = Core Authorization Specification
- MATCH = Core Matching and Rule Evaluation Specification
- API = Core API Specification (SCP 1.0)
- WIRE = Core API and Wire Protocol Specification
- RPS = Resource and Package Standard Specification
- SRPS = Shared Resource Package Standard
- AGENT = Agent Integration spec
- DASH = Dashboard Product spec
- SYNC = Dashboard API and Synchronization Protocol
- AUDIT = Cross-Document Consistency Audit
- HANDOFF = Consolidated Implementation Handoff

General rule used: for a given subject, the component spec that *owns* the
subject is authoritative (AUTHZ for permissions, MATCH for matching, DB for
persistence, API for the local protocol). Security-restrictive interpretations
win over permissive ones.

## R-01 Local API envelope: API (SCP 1.0) vs WIRE

- Conflict: API uses `protocol: "synlibra.core"`, `protocol_version: "1.0"`,
  `method`, `params`, `status`, and dotted codes (`CORE.PERMISSION.DENIED`).
  WIRE uses `urn:synlibra:core-api:1`, `api_version`, `operation`,
  `parameters`, and underscore codes (`CORE_PERMISSION_DENIED`).
- Decision: **API (SCP 1.0) is canonical** for the envelope, method names and
  error codes. The DB spec uses the same dotted error style. Both specs agree
  on framing (4-byte big-endian length, 1 MiB request max, UTF-8 JSON).
- WIRE features without an API equivalent are added as SCP methods using the
  API naming style. Mapping:

| WIRE | SCP 1.0 (implemented) |
|---|---|
| `core.health` | `system.health` |
| `core.capabilities` | `system.capabilities` |
| `client.register` | `agent.register` |
| `rules.evaluate` | `resource.evaluate_rules` |
| `dependencies.resolve` | `resource.resolve_dependencies` |
| `core.changes_since` | `changes.get_since` |
| `search.query` | `resource.search` (added; see R-05) |
| `resource.archive/restore/delete` | `resource.set_state` (`archived`, `active`, `deleted`) |
| `policy.status` | `policy.get_status` |
| `acknowledgment.status`/`list_required` | `acknowledgment.get_status` |
| `audit.read` | `audit.get_events` |
| `audit.submit` | `audit.submit` (added, adapter-reported events; never trusted as Core-verified) |
| `maintenance.integrity_check` | `maintenance.health_check` |
| `maintenance.backup/restore` | `maintenance.backup` / `maintenance.restore` (added) |
| `package.import_status` | `package.import_status` (added) |

- Error code mapping: WIRE codes without an API equivalent are added in the
  dotted form, e.g. `CORE_SCOPE_DENIED` → `CORE.PERMISSION.SCOPE_DENIED`,
  `CORE_RULE_CONFLICT` → `CORE.RULE.CONFLICT`, `CORE_CONTEXT_CAPACITY` →
  `CORE.RULE.CONTEXT_CAPACITY`, `CORE_DEPENDENCY_CYCLE` →
  `CORE.RESOURCE.DEPENDENCY_CYCLE`, `CORE_REQUEST_TIMEOUT` →
  `CORE.API.TIMEOUT`, `CORE_INTERNAL_ERROR` → `CORE.SYSTEM.INTERNAL`. The full
  registry is in `internal/errs/registry.go` and `schemas/api/1.0/errors.json`.

## R-02 Permission table: DB `resource_permissions` (allow/deny) vs AUTHZ `permission_grants`

- Decision: **AUTHZ wins.** We implement `permission_grants` with positive
  grants only, `grant_source` (local/organization/system), scope,
  `expires_at` and `revoked_at`. Organizational *restrictions* are modelled as
  policy restrictions from the verified policy snapshot, not as deny rows. The
  DB spec's `resource_permissions` table is not created. The API's
  `decision_source: explicit_deny` is returned when a verified organization
  restriction denies the operation.

## R-03 Policy table names

- DB: `policy_state`, `change_log`. AUTHZ: `active_policy_state`,
  `change_events`.
- Decision: use **DB names** (`policy_state`, `change_log`). The DB spec owns
  persistence naming. The AUTHZ semantics (authorization generation and policy
  generation counters) are stored in `policy_state` and `core_settings`.

## R-04 Principal types

- DB: user/group/agent/system/organization. AUTHZ:
  local_user/agent/service/organization. Teams come from verified org policy.
- Decision: `principal_type ∈ {local_user, group, agent, service, system,
  organization}`. AUTHZ's names are used for the overlapping types. `group`
  (DB) is kept for local groups. `system` (DB) is the built-in Core principal.
  Org teams are `group` principals with `source = organization`, and they
  exist only while backed by an active verified policy.

## R-05 Tier 2 "search and match" vs MATCH's deterministic-only rule

- Greenfield instructions: Tier 2 is "search and match". MATCH forbids
  embeddings and probabilistic retrieval for rule evaluation.
- Decision: Tier 2 selection = **deterministic MATCH evaluation** of each
  resource's `matching` condition (three-valued) **plus** deterministic
  normalized term/phrase triggers (Unicode NFKC + casefold, stop-words,
  conservative plural folding, no prefix/substring or similarity scores, no
  top-K cap). `resource.search` exposes the same deterministic text search for
  explicit user queries. No embeddings anywhere. Tier 1 is never searched.

## R-06 Retrieval decisions vs evaluation decisions

- API `resource.retrieve` statuses: complete / complete_with_warnings /
  incomplete / blocked. API `resource.evaluate_rules` decisions: allow / deny /
  require_acknowledgment / review_required / incomplete / conflict. MATCH has
  its own result statuses.
- Decision: the API vocabularies are the wire contract. MATCH-internal statuses
  map onto them in `internal/rules/result.go` (table documented there and in
  `docs/CONTRACTS.md`).

## R-07 Two package standards (RPS vs SRPS)

- Both define `.synpkg` (ZIP) with a manifest, a SHA-256 file inventory and
  optional Ed25519 signatures. They differ in field names and some rules.
- Decision: **RPS is authoritative** for the resource document and package
  layout (it is the normative JSON-Schema 2020-12 spec). SRPS rules are applied
  where RPS is silent. Field-level differences are listed in this section when
  Phase 6 is implemented (see R-07a...).

## R-08 Errors for not-found vs forbidden

- WIRE: "Resource not found or not disclosable". AUTHZ: content must not leak
  before authorization.
- Decision: resources the caller may not read return
  `CORE.RESOURCE.NOT_FOUND` (non-disclosure). `CORE.PERMISSION.DENIED` is
  returned only when the caller can already see the target (e.g. it may read
  but not update).

## R-09 AUTHZ reason codes vs wire error codes

- AUTHZ defines `AUTHN.*` / `AUTHZ.*` decision reason codes; the Core API wire
  format uses dotted `CORE.*` codes (R-01).
- Decision: the wire `error.code` is always a registered `CORE.*` code. The
  AUTHZ reason is carried in `error.details.reason_code` (e.g.
  `CORE.PERMISSION.DENIED` + `reason_code: "AUTHZ.NO_GRANT"`). Audit events
  store the AUTHZ reason in `audit_events.reason_code`.

## R-10 Retrieval profile (tier, priority, matching) for every resource type

- MATCH defines Tier 1 (always injected) and Tier 2 (searched/matched). RPS
  carries `tier`/`matching` only inside the `standing_rule` payload, and the
  RPS envelope has `additionalProperties:false`.
- Decision: every revision carries a Core-local **retrieval profile** in
  `resource_revisions.retrieval_json` (`tier` 1|2, `priority` 0-1000,
  optional `matching` expression, normalized `triggers`). It is Core metadata,
  not part of the portable envelope, so packages stay RPS-valid.
  - `standing_rule`: profile is derived from `payload.rule` (tier, priority,
    matching); it cannot be overridden independently.
  - Other types: default Tier 2, priority 500; the owner may set the profile.
  - Imported or untrusted content can never self-elevate to Tier 1: Tier 1
    requires trust level `locally_trusted` or higher, otherwise the resource
    is indexed as Tier 2 and a validation warning is recorded.
- A derived `resource_index` + `resource_index_terms` table pair (rebuildable,
  same-transaction maintenance) serves Tier 1 loading and Tier 2 term lookup.

## R-11 Authorization gaps filled in Phase 4

AUTHZ leaves these points open; each choice takes the fail-closed option.

- **Owner baseline authority.** AUTHZ requires default deny but gives no
  bootstrap grant. At open, Core gives the owner a `system`-sourced `global`
  grant for every registered permission it has never held. A grant the owner
  held and that was revoked is not re-created. Global grants never reach
  organization scope (§6.3), so this cannot override organizational authority.
- **Extension reason codes.** These are added to the §16 table, used in
  `error.details.reason_code` and `audit_events.reason_code`:
  - `AUTHN.AGENT_REVOKED`: wire code `CORE.API.AGENT_REVOKED`.
  - `AUTHZ.PERMISSION_UNKNOWN`
  - `AUTHZ.RESOURCE_NOT_FOUND`: always sent on the wire as
    `CORE.RESOURCE.NOT_FOUND`.
  - `AUTHZ.RESOURCE_UNAVAILABLE`: wire code `CORE.RESOURCE.INVALID_STATE` or
    `CORE.RESOURCE.QUARANTINED`.
  - `AUTHZ.SYSTEM_PRINCIPAL`: Core-internal operations.
- **Outcome → wire mapping.**
  - identity_invalid → `CORE.API.AUTHENTICATION_FAILED`, or
    `CORE.API.AGENT_*` for agents.
  - Scope mismatch → `CORE.PERMISSION.SCOPE_DENIED`.
  - conflict → `CORE.RULE.CONFLICT`.
  - evaluation_error → `CORE.PERMISSION.DENIED`, retryable when state was
    unavailable.
  - Everything else → `CORE.PERMISSION.DENIED`.
  - A caller who cannot read a targeted resource always gets
    `CORE.RESOURCE.NOT_FOUND`.
- **Generation counter.** SQLite triggers (migration 0002) advance
  `authorization.generation` on every insert or update of grants, principals,
  memberships, agents, machines, resources and policy state, in the same
  transaction. No code path can skip an invalidation. Without the counter the
  engine does not cache.
- **Cacheable decisions.** Sensitive and protected permissions and
  operation-specific checks are never cached. Every cached allow is bounded by
  the earliest expiry along its grant chain.
- **Lifecycle check order.** The lifecycle-state check (§11.2 step 12) runs
  after grant lookup, so callers without a grant learn nothing about a
  resource's state.
- **Delegation limits.** Local delegation cannot create global, team or
  organization scope grants (§9.5). Protected permissions (`backup.restore`,
  `policy.sync`) can be delegated only by the system principal.
- **Agent identity binding.** Until agent registration exists (Phase 9),
  every request that names an `agent_instance_id` not bound to the session by
  Core is refused with `CORE.API.AGENT_NOT_REGISTERED`.
- **Denial audit.** Denials are queued and written by one background writer.
  They can arise while the single writer connection is held, so a synchronous
  write would deadlock. Drops are counted and logged, never silent. Allowed
  protected changes (grant, revoke) are audited inside their own transaction,
  so an audit failure aborts them. For identity-invalid denials, claimed IDs go
  in details (`claimed_*`) and never in the actor columns.

## R-12 Product boundary: Synlibra (MIT) vs Synlibra Compliance Engine (paid)

These points come from the owner's clarification. They agree with the
Dashboard spec (§3, §24) and do not change any semantics.

- **Synlibra** is MIT-licensed. It includes Core, the agent integration
  contract, packages, matching, and the client side of enrollment and policy
  sync. This repository holds only Synlibra.
- **Synlibra Compliance Engine** is a separate paid product for
  organizational oversight. It is the web dashboard described in the Dashboard
  spec. Org administrators are designated per organization.
  - Hosted: priced per seat in three tiers (1-50, 51-100, 101+).
  - Self-hosted: the same dashboard, shipped as a Docker container. Policy and
    sync semantics are identical (Dashboard §3.2). The host's only real job is
    running the container. Dashboard §3.2 requires customer-controlled
    backup, keys, upgrades and recovery; those must be safe automatic
    defaults, not manual setup.
- **Repositories.** Synlibra: https://github.com/NMBR5sgit/Synlibra (public, MIT). Synlibra Compliance Engine: https://github.com/NMBR5sgit/Synlibra-Compliance-Engine (private).
- **Its code does not live in this repository.** The paid server
  (Phases 11-12 dashboard side) is kept out of the MIT repo. This repo carries
  only the open protocol: enrollment, signed policy bundles, sync, audit
  upload schemas, and the Core-side client. Any dashboard can interoperate
  through that protocol, and no paid code is needed to build, test or run
  Synlibra.
- **Standalone (no org) mode turns off every compliance feature.** That
  covers organizational restrictions (the `Restrictions` hook is a no-op), the
  mandatory policy and acknowledgment requirements, compliance audit upload,
  and seat or license checks. Core never phones home. This matches how the
  Standing Rules Database skill/plugin behaves. Compliance features turn on
  only after explicit enrollment (`policy_state.organization_id` set and a
  matching active machine).
- **Relationship to Standing Rules Database (SRD).** Synlibra replaces SRD's
  functionality for SRD skill/plugin users. Both projects stay maintained. SRD
  is a reference only: Synlibra has no dependency on SRD and shares no code
  with it. An SRD-to-Synlibra import path (standing rules → `standing_rule`
  resources) is planned as part of package import (Phase 6).
- **Owner terminology.** Two different roles are both called "owner":
  - The *local Synlibra owner* (R-11 baseline grants) is the OS user who runs
    Core.
  - The *self-hosted dashboard host* is the organization operating the
    container.

  The two are unrelated. Local owner authority never reaches organization
  scope.

## R-13 Organization enrollment via environment variable

Owner direction: enrollment must be easy at install time or later and work the
same on every OS. Standing Rules Database uses an environment variable for this
instead of a registry setting.

- **Delivery.** The admin's enrollment invitation (Dashboard API §8.2-8.3) is
  delivered as one enrollment code in `SYNLIBRA_ORG_ENROLLMENT`. The code
  carries the Compliance Engine URL and the single-use, expiring token. The
  same code also works on the command line: `synlibra-core enroll <code>`.
  This gives the §8.2 step 4 "approved secure process" one portable form,
  whether it arrives through MDM, an installer flag or a shell profile.
- **When it is read.**
  - At `init`, which covers install time.
  - At every Core start, which covers enrolling later.
  - Core attempts enrollment only when the machine is not already enrolled.
    The token is consumed by the Compliance Engine. After that the variable is
    inert: a used token cannot enroll anything again.
- **Enrollment state lives in Core, not in the variable.** After §8.2 succeeds:
  - The organization ID, machine credential reference and policy state are
    stored in Core's database.
  - The machine private key is stored in the OS key facility (§8.5).
  - The variable is never needed again.
- **Changing or removing the variable never unenrolls.** Leaving an
  organization is an explicit action, allowed only if the organization's
  policy permits it.
- **Tampering is reported, not hidden.**
  - Core keeps a hash of the code it enrolled with. At each start Core compares
    the current variable with that hash. If the variable is removed, changed or
    points at a different tenant, Core records a local audit event and sends
    `enrollment_config_changed` in its next `machine.health.report` (Dashboard
    API §16). The Compliance Engine records the event as an incident and
    escalates it to org admins.
  - If someone removes Core or its data entirely, the machine stops reporting.
    The Compliance Engine shows it as offline or unknown, never as healthy
    (§16), and escalates after the org-configured threshold.
- **Secret handling.** The code is treated as a credential (§8.3):
  - It is never logged.
  - It is never shown in `system.capabilities` or the health output.
  - It is redacted in diagnostics.
  - Because the token is single-use and expires, a code left behind in a
    profile has no value after enrollment.
- **Standalone.** If the variable is unset and the machine was never enrolled,
  there is no enrollment and every compliance feature stays off (R-12).
- **Implementation.** Phase 10, with the open enrollment and policy-sync
  protocol. The Compliance Engine handling of the incident is in its separate
  repository.

## R-14 People and machines are many-to-many

Owner direction: depending on the organization, several people may use one
machine, and one person may use several machines. Dashboard API §17.1 reads as
one employee per machine. Here it is generalized; Dashboard §29's single
"People and machines" area is split into two task areas (SETTINGS_LAYOUT).

- **Three records, not two.**
  - **Machine.** The physical or virtual device. It is the enrolled identity
    (Dashboard API §8.4), independent of OS user, name and network.
  - **Installation.** One Core instance on that machine. Core is per OS user:
    it uses a private per-user data directory, and only the owner can open
    its endpoint. A shared machine therefore runs one installation per OS
    account. Each installation enrolls under the same machine record, has its
    own key, and reports its own health.
  - **Person.** An org member. A person is linked to an installation through
    that installation's OS account. One person can have installations on
    many machines, and one machine can host installations for many people.
- **Assignment is a set of time-bounded links.** Machine↔person and
  machine↔department links carry start and end times. §17.2 and §17.3 apply
  per link: when a person leaves, only that person's links are revoked, and
  other people's installations on the same machine are unaffected. On
  transfer, the old link is revoked before the new one becomes active.
- **Which policy applies.**
  - On an installation: the person's policy, plus the machine's department
    policy, plus organization-wide mandatory policy.
  - The usual AUTHZ §7 rules hold: a mandatory restriction wins, and
    equal-authority conflicts fail closed.
  - Acknowledgments belong to the person. They are recorded per person, not
    per machine, and follow the person to every machine they use.
- **Shared OS account** (kiosk or lab machine, many people on one login).
  Core cannot tell the people apart. The installation is assigned to a
  department or machine group, not to a person. Only machine and department
  policy apply, and person-level acknowledgments cannot be attributed. The
  dashboard shows this state explicitly instead of guessing a person.
- **Revocation.**
  - Revoking a machine revokes every installation on it (AUTHZ §12.4).
  - Revoking a person revokes only that person's installations.
  - Neither deletes personal resources.
- **Core impact.** The local `machines` row stays machine-level. Phase 10 adds
  installation identity to enrollment and to the health report. Core does not
  move to a machine-wide shared data directory: each OS user's data stays
  private.

## R-15 Resource lifecycle gaps filled in Phase 5

RPS, MATCH and the API spec leave these points open or inconsistent. Each
choice is fail-closed and covered by tests in `internal/resources`,
`internal/rules`, `internal/semver` and `internal/api`.

- **Matching language.** One document form:
  `{"language":"synlibra.match","version":"1.0.0","expression":node}`.
  - Nodes: `{"operator":"always"}`, `all`/`any` with `conditions` (1–64),
    `not` with `condition`, and field conditions `{field, operator, value}`.
  - MATCH's alternative top-level `mode`/`conditions` form and the version
    string `"1.0"` are rejected.
  - Limits: depth 16, 256 nodes, lists of 256 values, strings of 1024
    characters.
  - Only the 17 MATCH §4.2 fields are registered. None is numeric or
    version-typed, so `greater_than`, `less_than` and `version_satisfies` are
    rejected as incompatible in 1.0.0.
- **SemVer.** Strict SemVer 2.0.0.
  - Constraints are `*` or space-separated comparators (`=`, `>`, `>=`, `<`,
    `<=`, `^`, `~`) over full versions.
  - There is no `||`.
  - Pre-releases match only comparators on the same `major.minor.patch`
    (npm rule).
- **Authored vs stored documents.**
  - Create and update take the RPS envelope without the Core-managed
    `resource.id`, `revision_id`, `revision_sequence`, `created_at` and
    `updated_at`. Supplying any of them is `INVALID_CONTENT`.
  - Core stores the canonical (RFC 8785) authored document, and
    `content_hash` is its SHA-256.
  - Reads inject the managed fields: `updated_at` is the revision's creation
    time.
  - Inline documents are capped at 64 KiB; larger data must be attachments.
  - The 1.0.0 envelope is closed, so `extensions` (§15.2) is not accepted
    until a later format version registers it.
- **Compatibility.** `minimum/maximum_core_version` are compared with the
  resource-contract level `1.0.0`, not the pre-release build version.
  `required_features` must be advertised API features or one of
  `resource.revisions`, `resource.dependencies`, `resource.attachments`.
- **Trust and tier.**
  - Content created directly by a person is `locally_trusted`. Content created
    through an agent is `untrusted`, and an agent revision resets trust to
    `untrusted`.
  - A declared Tier 1 without trust ≥ `locally_trusted` is indexed as
    effective Tier 2 and a warning is recorded, so content cannot raise its
    own tier.
  - Non-rule types take an optional `retrieval` profile (tier, priority,
    matching, triggers). Standing rules accept only `triggers`; everything
    else comes from `payload.rule`.
- **Payload rules.**
  - Standing rules:
    - `enforcement` ∈ {mandatory, advisory}.
    - `conflict_handling` ∈ {surface_conflict}.
    - `unknown_context` ∈ {apply, exclude, require_clarification, fail};
      `exclude` is invalid at Tier 1.
  - MCP servers: `stdio` only, `allow_remote` false, and credential-like
    variables must use `credential_ref:<id>` values.
  - Tool schemas may use only `#` references.
  - Workflow step types: instruction, validation, resource (needs
    `resource_id`), acknowledgment.
  - Configuration values are validated against a constrained JSON Schema
    subset; unknown keywords are rejected.
  - Template placeholders are `{{name}}` and must be declared.
  - Collections: static means members only with a null query; dynamic means
    query only.
- **Lifecycle transitions.** Each transition names the permission that
  authorizes it (`internal/resources/lifecycle.go`):

  | From | To | Permission |
  | --- | --- | --- |
  | draft | pending_validation | revise |
  | draft | active | activate |
  | draft | archived | archive |
  | pending_validation | draft | revise |
  | pending_validation | active | activate |
  | pending_validation | archived | archive |
  | active | inactive, deprecated | deactivate |
  | active | archived | archive |
  | inactive | active | activate |
  | inactive | deprecated | deactivate |
  | inactive | archived | archive |
  | deprecated | active | activate |
  | deprecated | inactive | deactivate |
  | deprecated | archived | archive |
  | archived | inactive | archive |
  | any non-deleted state | quarantined | quarantine |
  | quarantined | inactive | release_quarantine |
  | any non-deleted state | deleted | delete |
  | deleted | inactive | restore |

  - Same-state and unlisted transitions are checked against `resource.read`
    first (so unreadable resources stay `NOT_FOUND`). They then return
    `INVALID_STATE` and are audited as `resource.state_change_rejected` in a
    separate transaction after the rollback.
- **Activation invariant.**
  - Activating a resource requires its direct required dependencies to
    resolve, and required static collection members to be active or
    deprecated.
  - Revising an active resource must keep that true.
  - Dependents never block a delete or a quarantine.
- **Dependencies.**
  - Unresolved dependencies are allowed in draft.
  - A target is `missing` if it is absent or unreadable by the caller, and
    `unavailable` if it is not active or deprecated.
  - Publisher, pinned revision and version constraint are checked.
  - Deprecated targets resolve with a warning.
  - Cycles in dependencies or static collection membership are rejected with
    a walk bounded to 1000 nodes. Resolution lists direct dependencies only.
- **Scope mapping.**
  - personal → the caller's human user.
  - local_shared → this machine.
  - organization → the verified organization (denied when not enrolled).
  - The owner is always the human; `created_by` is the calling principal.
- **List.**
  - Requires `resource.list` on the caller's user scope and filters results
    by `resource.read`.
  - Pages hold 1–500 rows (default 100); each call examines at most 5000
    rows.
  - By default every state except deleted is listed.
  - Continuation tokens are AES-GCM sealed with a per-process key, because a
    cursor can name a row the caller cannot read. They are bound to the
    filters and expire when Core restarts. A null token means the listing is
    complete.
- **Idempotency.**
  - The key is optional on mutations.
  - The record is read and written in the mutation's own transaction.
  - The request hash is SHA-256 of the method and the canonical params.
  - Reusing a key with a different hash returns
    `CORE.API.IDEMPOTENCY_CONFLICT`.
  - Records are kept for 24 h, and expired ones are purged in batches of 100
    on write.

## Unresolved material decisions

None currently block implementation. Items that need product input before a
*release* (not before implementation) are tracked in `docs/STATUS.md` →
"Open product questions".
