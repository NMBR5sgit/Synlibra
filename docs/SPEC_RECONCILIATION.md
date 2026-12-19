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

## R-16 Package and content-transfer gaps filled in Phase 6

RPS §3 and §10-14 and API §13 and §16 leave these points open or
inconsistent. Each choice is fail-closed and covered by tests in
`internal/packages`, `internal/transfers`, `internal/api` and
`cmd/synlibra-core`.

- **Packaged resource documents.**
  - `resources/<id>/resource.json` carries the full RPS envelope, including
    the managed `id`, `revision_id`, `revision_sequence`, `created_at` and
    `updated_at`.
  - The importer validates the managed fields, strips them, and validates
    the rest exactly like an authored document (R-15).
  - The resource and revision IDs must equal the manifest inventory entry.
- **Retrieval profiles are not portable.**
  - A newly created resource gets the default profile.
  - An install/update of an existing resource keeps its local profile.
- **Import operations (RPS §4.4).**
  - `copy` gives every packaged resource a new ID. Internal references are
    remapped: dependencies, pinned revisions, static collection members and
    workflow step `resource_id`s. External references keep their IDs.
  - `install_update` keeps resource IDs. It creates missing resources and
    adds a new revision to existing ones. The type must match, and the
    caller needs `resource.revise` on each existing resource.
  - An ID owned by someone the importer cannot read is
    `CORE.RESOURCE.IDENTITY_CONFLICT`. It is neither updated nor revealed.
  - Local revision IDs are always new. Pinned internal revisions are
    remapped to them. The original resource ID, revision ID and sequence
    are kept in immutable `resource_provenance` rows.
- **Lifecycle on import.**
  - Imported resources are drafts.
  - `package.validate` takes `activate: true` to activate newly created
    resources in dependency order. This needs `resource.activate` and
    resolvable required dependencies.
  - Updated resources keep their state. An updated active resource must
    still meet the activation invariant after all items are written,
    otherwise the import fails and the prior revision stays current.
  - Any failure rolls back the whole import.
- **Two-step import (API §16).**
  - `package.validate` runs every check without changing resources. It
    records a validated import bound to the principal and agent instance,
    which expires after one hour. Extra parameters: `scope` (default
    `personal`), `activate`, `require_trusted`.
  - `package.import` re-validates the stored package and re-evaluates
    trust. A key revoked since validation fails the import.
  - `expected_changes` must list exactly the updates the import would make
    now, each with the current revision. An empty list confirms "no
    updates". Anything else is `CORE.PACKAGE.INVALID` with check
    `expected_changes` and the correct list in the details.
  - A validated import commits once. Retries use `idempotency_key`.
  - Attachment blobs are staged before the database transaction.
  - Open gap: Phase 6 does not reclaim blob files. Staged blobs of
    failed imports, uploaded packages and exported archives stay on disk.
    The integrity check reports unreferenced files as `orphan_blob_files`.
    Reclamation is left to the maintenance work of a later phase.
- **Signatures and trust (RPS §11).**
  - The outcomes are the RPS §11.1 set plus `unknown_key`: the key ID is not
    registered locally. Like `unsigned`, it gives no trust and does not
    block import.
  - `invalid`, `revoked` and `expired` reject the package with
    `CORE.PACKAGE.UNTRUSTED`.
  - A malformed envelope, or one whose `manifest_digest` differs from the
    manifest, is `CORE.PACKAGE.INVALID` (check `signature`).
  - Trust needs an active anchor whose window contains now. If the anchor
    is bound to a publisher, it must match the manifest publisher.
    Organizational anchors apply only to the verified enrolled
    organization. Organization policy keys never sign packages.
  - Trust levels: a local anchor gives `locally_trusted`, an organization
    anchor gives `organization_trusted`, anything else gives `untrusted`.
    Trust comes from the signer, never from the importer.
  - Agents can never create trust. Anchors and the signing key are managed
    only by person-only CLI commands (`signing-key-create`,
    `signing-key-show`, `trust-add`, `trust-revoke`, `trust-list`). These
    take the data-directory lock, so Core must be stopped.
  - Revocation is final.
  - The signing key is stored in `<data>/keys/package-signing-key.json`
    (owner-only), never in the database, so backups and exports do not
    carry it. Creating it also registers its public key as a local anchor.
  - `package.export` with `sign: true` is refused for agents (API §16.3).
- **Export (RPS §14).**
  - Requires `resource.read` and `resource.export` on every exported
    resource, including pulled-in dependencies.
  - `include_required_dependencies` pulls in required dependencies and
    required static members transitively. Without it they are listed in
    `external_dependencies`.
  - Every attachment must be available, otherwise `CORE.BLOB.MISSING`.
  - Manifest defaults: name `Synlibra export`, version `1.0.0`, publisher
    `synlibra.local` / `Local Synlibra export`. When signing, the publisher
    is the signing key's publisher. `minimum_core_version` is the highest
    among the resources; `required_features` is their union.
  - The archive is deterministic (sorted entries, fixed timestamps).
  - The finished archive is reopened and validated (including the
    signature) before it is stored as a blob and offered through a
    download transfer.
- **Archive validation (RPS §3.3).**
  - Limits are the RPS defaults: 512 MiB compressed, 1 GiB total, 256 MiB
    per file, 10,000 files, 2,000 resources, 512-byte paths, 8 MiB JSON,
    depth 64.
  - Paths must be NFC. Collisions after case-folding are rejected.
    Directory entries are allowed but path-checked, and must not shadow a
    file.
  - Symlinks, non-regular files and encrypted entries are rejected. Only
    Store and Deflate compression are accepted.
  - Real decompressed sizes are enforced while streaming, so headers that
    understate sizes (ZIP bombs) fail.
  - Attachment files must sit at their content address. Every resource
    document must have role `resource` at `resources/<id>/resource.json`.
  - `created_at` must be a UTC RFC 3339 timestamp, which is stricter than
    the schema's `date-time`.
  - Validation reports name the failed check in `details.check`.
- **Content transfer (API §13).**
  - Upload purposes:
    - `attachment`: `resource.create` on the user's scope, at most
      256 MiB.
    - `package`: `resource.import`, at most 512 MiB, media type
      `application/zip` or `application/vnd.synlibra.package+zip`. The
      content is ZIP-magic-checked at finish.
  - The spec example purpose `resource_revision` is not accepted. Resource
    documents travel inline (8 MiB JSON limit).
  - Only Core creates downloads (`package.export`). Clients reading a
    download omit `data_base64`.
  - Chunks are 256 KiB except the last, with offset = index × 262144, sent
    in order. Re-sending a received chunk with identical bytes is a no-op;
    different bytes are rejected.
  - Uploads are owned by the principal, agent instance and connection.
    Downloads and cancellation check only principal and agent. Other
    callers get `CORE.TRANSFER.NOT_FOUND`.
  - Transfers live 15 minutes and do not survive a Core restart: startup
    clears the temp directory, and a lost part file fails the transfer
    with `CORE.TRANSFER.INCOMPLETE`.
  - A finished package upload must be validated within the transfer
    lifetime.
## R-17 Matching and rule-evaluation gaps filled in Phase 7

MATCH defines the semantics; it leaves the following to the implementation.
Phase 7 builds the engine; Phase 8 exposes it as `resource.retrieve` and
`resource.evaluate_rules`.

- **Package.** `internal/evaluation` (rank 4) holds the pipeline. It cannot
  live in `internal/rules` because `resources` imports `rules`. `rules` keeps
  the language: `Evaluate`, `BuildContext` and the status registry
  (`result.go`).
- **Three-valued logic.** Kleene logic without short-circuit, so matched and
  unknown fields are complete. A missing field is unknown. `null` is a known
  "no value": `not_equals` is true and every other operator is false. `exists`
  is never unknown: it is true iff the field is present and non-null. Empty
  strings and lists are ordinary values. Text compares after NFC, plus
  `cases.Fold` for case-insensitive fields. Identifiers compare exactly.
  Text `contains` is a substring test. An invalid document is never partially
  evaluated (`ok=false`).
- **Context.** Unknown fields and caller-supplied Core- or org-verified fields
  are rejected (`CORE.API.INVALID_REQUEST`). Limits: lists ≤256 items, 1024
  items in total, identifiers 1–256 bytes, text ≤1024 characters, no control
  characters, and the whole context ≤64 KiB. A direct human caller has
  `agent_application` null and `agent_capabilities` []. Standalone has
  `organization_id` null and `team_ids` []. An enrolled installation without
  verified organization identity leaves both unknown, never guessed.
- **Status registry** (R-06). Severity order: failed > blocked >
  mandatory_context_incomplete > conflict > mandatory_context_overflow >
  degraded > complete_with_optional_omissions > complete. Mapping to
  retrieval statuses: complete → complete; optional omissions and degraded →
  complete_with_warnings; blocked and conflict → blocked; everything else →
  incomplete. Mapping to decisions: complete statuses → allow; blocked → deny,
  or require_acknowledgment when only acknowledgments block; conflict →
  conflict; everything else → incomplete. Only allow is permissive.
- **Profile extensions** (Core-local, not portable). Non-rule resources get
  `unknown_context` through the retrieval profile; standing rules get it from
  `payload.rule.behavior.unknown_context`. `exclude` is invalid at Tier 1.
  `conflict_group` (identifier), `conflicts_with` and `supersedes` (≤64
  UUIDv7 each) are accepted for every type. Package copy/export keeps them.
- **Tier 1.** Every applicable rule is included, with no ranking, and is never
  filtered by `max_results`, `resource_types` or exclusions. When matching is
  unknown, the declared behavior decides: `apply` includes the rule,
  `require_clarification` gives mandatory_context_incomplete, `fail` gives
  failed. No declared behavior gives mandatory_context_incomplete. A rule
  outside its validity period is not in effect. An unavailable, corrupt or
  undeliverable rule makes the set incomplete. An invalid definition fails
  the evaluation.
- **Tier 2.** A resource is eligible when its matching is true. If it has no
  matching, it is eligible when every term of one of its triggers appears in
  the optional request `query` (whole normalized terms, R-05). Explicit IDs are
  included after the authorization, lifecycle, trust, integrity and validity
  checks. An unreadable ID and an absent ID are reported identically
  (`unavailable`). Exclusions omit by ID or type. Unknown matching is
  reported with the missing fields. Order: explicit (request order); then
  matched project, task category, framework/language, file type/environment;
  then priority descending; then resource ID. There is no numeric score.
- **Authority.** Authority comes from the trust level: system_trusted → core,
  organization_trusted → organization, locally_trusted → local user,
  verified → imported, untrusted → untrusted. Content cannot raise it. A Tier
  1 resource below local trust is evaluated as Tier 2. Untrusted resources
  and facts are presented as information; rules, skills and workflows of
  trusted authority are presented as instructions.
- **Conflicts and supersession.** Supersession is applied first. It is valid
  iff the superseder has strictly higher authority, or equal authority and
  the same owner. A valid supersession omits the target, also at Tier 1. An
  invalid one keeps the target and records `invalid_supersession`. A shared
  `conflict_group` or `conflicts_with` makes a conflict. The higher authority
  prevails and the lower is omitted (`overridden_by_higher_authority`). Equal
  non-untrusted authority is unresolved: status `conflict`, never decided by
  recency, length or priority. Equal untrusted conflicts withhold the
  untrusted content. The conflict ID is a digest of type, group and member
  revisions.
- **Dependencies.** The dependency walk is transitive, through the caller's
  authorization (`Resolve`), local only, and memoized per revision. It is
  bounded at 1000 nodes and depth 32, with cycle detection as a safeguard
  (writes already reject cycles). Dependencies keep their own authority. Tier
  1 always delivers dependencies; a failed required dependency leaves the rule
  undeliverable and the set incomplete. A Tier 2 resource with a failed
  required dependency is omitted. A missing optional dependency is only
  reported. Dependencies are delivered before their dependents.
- **Lifecycle, validity, integrity.** Only active and deprecated resources are
  used. Fact `validity.effective_from/until` is checked against Core time; an
  unreadable time is invalid. sha256(content) must equal the stored hash, and
  the stored profile and document must parse; otherwise the resource is
  corrupt.
- **Budget.** The unit is bytes of the canonical (JCS) document. Mandatory
  content is measured first, including dependencies, and is never truncated.
  More than the budget or more than 1000 mandatory resources gives
  mandatory_context_overflow, with the required bytes and inventory, and
  nothing optional is delivered. Tier 2 then uses the remainder in order and
  stops at the first resource that does not fit. Delivery statuses are
  `content_included`, `reference_only` and `not_delivered`;
  `enforcement_verified` is always false.
- **Enforcement.** Enforcement comes from the agent capability level: 1
  advisory, 2 lifecycle, 3 execution. A direct human caller is advisory.
  Advisory hosts get `enforcement_not_guaranteed` and enforcement is never
  claimed for them.
- **Acknowledgments.** Requirements come from a `RequirementSource`. A
  standalone installation has none; Phase 10 supplies verified-policy
  requirements. Acknowledgments are read from the append-only table by the
  human principal only, so an agent cannot acknowledge for a person. States:
  required, acknowledged_unverified, acknowledgment_rejected, revision_changed,
  verified, expired, rescinded, exception_applies. Non-overridable
  requirements admit no exception. Any blocking requirement gives `blocked`.
- **Snapshot, cache, audit.** Each evaluation reads one `ReadTx` snapshot and
  reports its change sequence. There is no result cache, so the next
  evaluation sees every committed change. Statuses other than complete and
  optional omissions are audited afterwards in a separate transaction, with
  resource IDs and reason codes but never context values. An audit failure
  turns the result into failed. A deadline gives `CORE.API.TIMEOUT` (default
  10 s), never a permissive result.
- **Limits.** 10000 candidates (beyond that the evaluation fails with
  `candidate_limit_exceeded`), at most 1000 results when a caller asks for a cap (no default cap, R-27), a query of
  at most 4096 characters.

## R-18 Retrieval, governance and maintenance API gaps filled in Phase 8

1. **`resource.retrieve` request shape.** Params are `context` (matching registry fields only), `query`, top-level `resource_types`, `limits{maximum_results, maximum_content_bytes}`, `include_dependencies`, `include_content`. The spec example nests `resource_types` in `context`, but the context builder rejects unknown fields, so it is lifted to the top level. The `warnings` field is dropped: `errors` and `omissions` carry that information. `status` is the API retrieval status; `evaluation_status` is the detailed MATCH status.
2. **`resource.evaluate_rules`.** Evaluates standing rules only (no content). `decision` comes from `rules.Decision(status, ack_blocked)`; only `allow` is permissive and `enforcement_verified` is always false. `operation_id` is echoed.
3. **Authorization.** Both are self-authorized: the engine requires `resource.list` on the person's user scope and filters each resource by `resource.read`.
4. **`changes.get_since`.** Requires `resource.list`. Resource changes disclose `entity_id` only if readable or owned; every other entry is redacted but still signals a change. `full_refresh` is true when the cursor is older than the retained history or ahead of Core. `last_sequence` is the cursor to resume from, so clients can advance past filtered rows.
5. **`audit.get_events`.** Requires `audit.read` on the user scope. Without `audit.read` at global scope only events of the person and their agent principals are returned; the restriction is applied in the query, before any record is read.
6. **Acknowledgments.** `acknowledgment.submit` records for the person, never a caller-chosen identity or time. It is verified only when Core can establish the action: a direct local session with `interactive_local`, or an agent of capability level 2+ with `host_verified_user_action` and a `host_event_id`. Everything else is stored unverified and never satisfies a requirement. Unknown, rescinded or revision-mismatched requirements are `CORE.ACK.INVALID`. `acknowledgment.get_status` adds `determinable`: false when an organization is enrolled but no requirement source exists, so an empty list means "unknown", not "none".
7. **Policy.** `policy.get_requirements` returns `policy_evaluation` complete/incomplete with a reason; an enrolled installation without a verified, fresh policy and requirement source is incomplete (fail-safe). `api.Deps.Requirements` is the injection point; Phase 10 supplies the real source. Standalone reports `not_enrolled` with nothing required.
8. **`maintenance.health_check`.** Requires `maintenance.run` at global scope and only reports; repair is a CLI action.
9. **Blob GC (closes the R-16 gap).** `DB.CollectBlobs` and `synlibra-core gc [-dry-run]`. An unreferenced blob is first marked `pending_delete`, removed only on a later run after a grace period (minimum 30 minutes, longer than a transfer's 15), the record delete re-checks references in SQL, and the file is removed only after the record. Record-less files are removed only when older than the grace. An import that re-references a pending blob resets it to `available`; referenced blobs are never touched.
10. **Restore and trust change (implemented later).** Restore (DB spec A12 steps 1-9) and a resource trust-change method were deferred out of Phase 8 and are now implemented: a verified restore with a protected anti-rollback value kept outside the database (Phase 12a), and the person-only `resource.trust_change` method (Phase 12c). The person-only CLI trust commands from Phase 6 remain the local trust path.
## R-19 Agent integration contract gaps filled in Phase 9

1. **Who may register.** Only a direct person session holding `agent.register` on its own user scope. An agent session cannot register agents, and connecting to the endpoint grants nothing. The OS peer identity is the person's identity (R-02), so any process running as that person can register; that is the same trust boundary as the person using the CLI, and the registered agent still holds only what the person delegates.
2. **Requested capabilities are not grants.** `resource.retrieval`, `resource.management` and `acknowledgment` map to scoped grants on the person's user scope, delegated through the one authorization engine (`Engine.Grant`, audited, revocable). Unknown names and host-side capabilities (`lifecycle.interception`, `execution.control`) grant nothing. `granted_capabilities` reports exactly what was mapped.
3. **Capability level is never requested.** Registration always yields level 1 (advisory). Levels 2 and 3 are raised only by the person through `synlibra-core agent-set-level` (audited as `agent.level_changed`), because a level asserts that the host integration was verified. Level gates acknowledgment verification (R-18) and enforcement reporting (R-17).
4. **Session binding.** A session is bound by naming `agent_instance_id` in a request envelope. Core binds only when the instance exists, is active, belongs to this machine and to the person this connection authenticated as, and both the agent principal and the person are active. Otherwise nothing is bound and the request fails with `CORE.API.AGENT_NOT_REGISTERED` or `CORE.API.AGENT_REVOKED`. A bound session cannot switch instance. Revocation is re-checked on every request by the authorization engine.
5. **Known limit.** Instance identifiers are not secrets, so another process of the same person on the same machine can bind to a registered instance and exercise only that instance's delegated grants. This does not exceed what that process can already do as the person. A per-instance binding secret is a possible later hardening and is listed as an open question.
6. **`agent.get_status`** returns the bound instance's current registration state. **`agent.heartbeat`** records `last_seen_at` and returns `change_sequence` and `policy_generation` so an agent can notice stale caches; it proves nothing about enforcement.
## R-20 Organizational policy verification and activation (Phase 10)

1. **Bundle format.** The §12.2 bundle with these definitions the spec leaves open: `sequence` ≥ 1 and `previous_sequence` < `sequence`; `minimum_core_version` is SemVer; `scope` lists are empty for "no restriction"; `policy.freshness.maximum_offline_duration_seconds` is 60 s to 90 days (default 7 days); `behavior_after_expiration` is one of `policy_defined`, `continue_with_restrictions`, `block_controlled_operations`, `require_reconnection`, `restricted_state`, `disable_organization_rules` (R-27 item 5); acknowledgment requirements carry `requirement_id`, `title`, optional `resource_id`/`revision_id`, `valid_for_seconds`, `non_overridable`, `rescinded` and an optional `scope`. Strict decoding rejects unknown fields and duplicate keys; bundles are limited to 8 MiB.
2. **Digest and signature.** The digest is SHA-256 over the RFC 8785 form of the bundle with `integrity.digest` omitted. The signature (Ed25519, base64, stored separately) covers `"synlibra-policy-bundle/1\n" + tenant_id + "\n" + sequence + "\n" + digest`, so it is domain-separated and bound to one tenant and one sequence. The digest also covers every declared `resource_payloads` hash.
3. **Signer authority.** Only an `organization_policy` trust anchor of the enrolled tenant, with status `active`, valid at the issue time and now, may sign. Unknown, other-tenant, retired and revoked keys are refused with distinct reasons. A valid signature from any other key establishes nothing.
4. **Sequence.** A bundle not newer than the active sequence is `CORE.POLICY.ROLLBACK_REJECTED`, except an exact retransmission of the active bundle (same digest), which is an idempotent no-op. `previous_sequence` must equal the active sequence; a gap is `CORE.POLICY.INVALID` with reason `sequence_gap`. Full-state replacement is not supported; the sequence still cannot decrease (DB trigger).
5. **Atomic activation.** Verification and activation run in one transaction: bundle row, supersession of the previous bundle, policy state (generation + 1, freshness deadline = verification time + maximum offline duration), the machine's last policy sequence and an audit event commit together or not at all. A refused bundle is audited (`policy.rejected`: code, reason, identifiers, never content) and never occupies a sequence slot, so a forged bundle cannot block the genuine one.
6. **Error reasons.** The error code classifies and `details.reason` pinpoints: `bad_format`, `digest_mismatch`, `key_untrusted`, `key_revoked`, `key_retired`, `key_not_valid_at_issue`, `bad_signature`, `not_enrolled`, `tenant_mismatch`, `sequence_rollback`, `sequence_gap`, `scope_mismatch`, `incompatible_core_version`, `not_yet_effective`, `expired`, `invalid_policy`.
7. **Requirements and freshness.** `policy.Source` supplies acknowledgment requirements from the active bundle and implements the freshness rule. A standalone installation has none. An enrolled installation without a verified bundle is unknown, never unrestricted: evaluation is `blocked` with `policy_unavailable`, `acknowledgment.get_status` reports `determinable=false` and `policy.get_requirements` reports `incomplete`. After the freshness deadline, `continue_with_restrictions` keeps working and reports `policy_stale`; every other behavior, including `policy_defined`, blocks managed operations with `policy_stale` until an authenticated synchronization confirms the active sequence (`Manager.ConfirmFresh`). A missing deadline counts as expired.
8. **Team scope.** Team membership cannot be verified locally, so a team-scoped requirement applies; employee-scoped requirements match the person's external identity. Over-requiring is the safe failure.
9. **Carried, partially enforced.** `mandatory_resources` and `resource_restrictions` are enforced from the verified bundle (R-22). `storage_restrictions` is enforced (R-28). `client_restrictions` and `enforcement_settings` are verified as part of the signed bundle and stored, but Core does not enforce them yet. This is listed in STATUS and must not be presented as enforcement.
## R-21 Enrollment and organization synchronization (Phase 10b)

1. **Invitation.** `SYNLIBRA_ORG_ENROLLMENT` (or `synlibra-core enroll -invite`) holds base64url canonical JSON: `invitation_id`, `tenant_id`, `sync_url` (https only, no credentials, query or fragment), `token`, `expires_at` and `policy_keys` (`key_id`, `public_key`, `valid_from`; 1-16 Ed25519 keys). The invitation reaches the person out of band, so its policy keys are the trust bootstrap: they become `organization_policy` trust anchors, and every later bundle must verify against them (R-20).
2. **Enrollment.** The service must accept the invitation first. Only then, in one transaction, Core anchors the keys, records the organization, marks the machine active and audits `enrollment.completed`. The service's tenant must equal the invitation's, otherwise nothing is stored. Refusals are audited (`enrollment.rejected`).
3. **No silent move.** Enrolling again into the same organization is idempotent. A different organization is refused before any request is made; moving a machine is a deliberate audited operation, not an environment variable.
4. **Credential.** The machine credential is stored in the data directory (`machine-credential`, owner-only, atomic write), not in the database or the audit log. An enrolled installation without it reports `CORE.SYNC.AUTH_FAILED` instead of guessing.
5. **Transport.** Outbound HTTPS only, TLS 1.3 minimum, no redirects, bounded response size and timeouts. A certificate that does not verify is a failure and the credential is never sent.
6. **Cycle.** Latest policy, apply, report the outcome, upload audit, heartbeat. A newer sequence is fetched and verified by Core (R-20); a bundle Core refuses is reported with its stable reason and the cycle continues on the old policy. An equal sequence confirms freshness. A lower sequence from the service changes nothing.
7. **Audit upload.** Events go out in order in batches of 100 with a batch ID derived from machine and range, so a retry after a lost answer is the same batch. The cursor (`sync_state.audit_acked_sequence`, monotonic by trigger) advances only when the service reports the batch durably stored, and never beyond what was sent. A partial acknowledgment keeps the remainder queued. Events stay in the append-only audit table and are never deleted by upload.
8. **Backoff.** After a failure the next attempt waits 30 s doubling to 1 h, with +-20% jitter; an attempt inside that window makes no request (`CORE.SYNC.BACKOFF`). Success clears it. A rejected policy bundle is not a transport failure.
9. **Subscription.** `trial`, `active` and `grace` synchronize normally. `suspended` stops pulling policy but still reports and uploads audit. `terminated` stops all contact. Unknown values from the service are ignored. Local operation is limited only by policy freshness, never by subscription state.
10. **Serving.** `serve` synchronizes in the background every 5 minutes when enrolled; a standalone installation never starts the loop. `synlibra-core sync` runs one cycle with Core stopped.
11. **Not yet implemented.** Credential renewal, health reports, recovery status, policy payload (resource) transfer and removal of an organization anchor are absent. They are listed in STATUS.
## R-22 Organization rules override local settings (Phase 10c)

Owner direction (2026-12-18): on an installation enrolled in an organization, organization rules override anything the user set. One hard-coded rule: whenever local and organization rules conflict, the organization rule wins.

1. **Hard-coded precedence.** Authority is fixed by trust level, which only Core and verified processes set: Core security > organization policy > local user > imported > untrusted. In every conflict, supersession and budget decision, organization (and Core) content prevails over local content. Local tier, priority or declarations never change this. A local resource can't supersede organization content, local grants can't change organization-owned resources (AUTHZ A7.3), and local trust commands can't revoke organization keys.
2. **Caller input can't remove organization content.** Request `exclusions` and the `resource_types` filter narrow local content only. A matched or explicitly requested organization resource is delivered anyway, and an ignored exclusion is reported as `overridden_by_organization` (informational).
3. **`mandatory_resources`.** Entries: `resource_id` (UUID, unique), optional `revision_id` pin, optional `scope`. Each mandate in scope for the person becomes Tier 1 unconditionally (`reason: organization_mandate`), even if the resource's own profile says Tier 2 or its matching would not apply. A mandate that can't be honored makes the mandatory set incomplete, never silently skipped. That covers a resource that is absent or unreadable (`mandatory_resource_unavailable`), local content under a mandated ID (`mandatory_definition_invalid`), a revision other than the pinned one, and content whose digest differs from the bundle's `resource_payloads` declaration (`mandatory_resource_corrupt`).
4. **`resource_restrictions`.** Entries: `restriction_id` (unique), `resource_ids` and/or `resource_types` (at least one), optional `authorities` limited to `local_user`, `imported` and `untrusted` (empty means all three), and optional `scope`. Matching local content is withheld at every tier, including local Tier 1 rules, with omission reason `restricted_by_organization`. This doesn't fail the evaluation. A restriction can never withhold organization or Core content. A bundle that restricts a resource it also mandates is invalid.
5. **Scope.** Same as R-20 item 8: employee scope matches the person's external identity, and team scope applies (over-applying is the safe failure).
6. **Still not enforced.** `client_restrictions` and `enforcement_settings` are verified and stored only (`storage_restrictions` is enforced, R-28). Local capability toggles don't exist yet. When they do, organization values from `enforcement_settings` will take precedence and appear read-only (SETTINGS_LAYOUT).
## R-23 Credential renewal and signing-key rotation (Phase 10d)

1. **Machine key.** Enrollment creates an Ed25519 machine key in the data directory (`machine-key`, 0600, atomic write). Only the public half is sent to the organization. The key never leaves the machine.
2. **Renewal.** `POST /sync/v1/credentials/renew` carries the machine ID, a timestamp, a nonce and an Ed25519 signature over `"synlibra-credential-renew/1\n"+machine+"\n"+issued_at+"\n"+nonce`. A copied credential without the key can't renew. The credential and its expiry are stored together; a failed renewal keeps the old credential and is audited (`credential.renewal_failed`). Renewal happens within 15 minutes of expiry, and once, then the cycle retried, when the service answers `SYNC_CREDENTIAL_EXPIRED`.
3. **Terminal states.** After `SYNC_CREDENTIAL_REVOKED`, `SYNC_MACHINE_REVOKED` or `SYNC_MACHINE_UNKNOWN`, Core never tries to renew. Only an approved re-enrollment restores standing. The service's last stable code is kept in `sync_state.last_remote_code` so "revoked" is never confused with "offline", and success clears it.
4. **Key roles.** Organization signing keys are `organization_policy` anchors with role `policy`, or `recovery` (marked in `publisher_id`). The invitation may carry up to 4 `recovery_keys`.
5. **Rotation.** A bundle may carry up to 16 `trust_updates` (`add`, `retire`, `revoke`), authorized by the key that signs it. Old and new keys both work until the old one is retired. Key IDs are never reused. Revocation is final. An update that would leave no usable policy key is refused, so an organization can't lock itself out.
6. **Recovery.** Only a recovery key can change recovery keys. A recovery key can sign only a bundle that changes trust and leaves the enforceable policy byte-identical (`recovery_scope_violation` otherwise). This lets an organization replace a compromised primary key without that key.
7. **Atomicity.** Trust updates apply in the same transaction as bundle activation. A refused bundle changes nothing.
8. **Still open.** Health and recovery status reports, and resource payload transfer.
## R-24 Machine health reporting (Phase 10e)

1. After heartbeat in each sync cycle, Core sends `POST /sync/v1/health` (§16). The report holds only counters and stable codes: Core version, OS and architecture, policy sequence and generation, last policy verification time, whether the policy is fresh, audit queue depth, sync failure count, last sync time, last local and remote error codes, and database readability. Prompts, conversations, secrets and other local activity are never included.
2. Core reports `healthy`, `degraded` or `unhealthy` with a `reasons` list. `unhealthy` means the local database can't be read. `degraded` means no active policy (`no_policy_active`), a stale policy (`policy_stale`), failing syncs (`sync_failing`), or more than 1000 unacknowledged audit events (`audit_queue_deep`). `unknown` and `offline` are derived by the service from silence; Core never claims them.
3. Health is advisory. A service that refuses it doesn't stop policy or audit flowing; the cycle result carries `HealthError` with the stable code.
4. **Not implemented: `/sync/v1/recovery/status`.** The spec names the endpoint but defines no payload or trigger. Building one would mean inventing a protocol. It is recorded as an open question.
5. **Not implemented: resource payload transfer.** The bundle declares `resource_payloads` (ID, digest, size), but the spec defines no endpoint to fetch them. Core enforces the declared digest against any delivered content (R-22) but has no way to fetch it yet. It is an open question.
## R-25 Organization vault and resource delivery (approved)

Owner decision (2026-12-18): each organization has a vault in the Compliance Engine holding its resources, and bundles link to them through packages. The refinements below were confirmed by the owner. Items 1-5 are implemented in Phase 12 (fetch, digest verification, trusted install through the existing package pipeline, `package` publisher trust role, dedupe); item 6 (removal/archival) is deferred to a focused follow-up because it needs a package→resource registry. The vault itself is Compliance Engine work.

1. **Vault.** The Compliance Engine stores org resources as signed Synlibra packages (the existing package format). Each package is addressed by its SHA-256.
2. **Package key.** Packages are signed by an org `package_publisher` key bound to the tenant, never by a policy key (policy keys sign policy only, as `EvaluateTrust` already enforces). The key is delivered through bundle `trust_updates` with a new role `package`, so it is authorized by the policy signer and can be rotated and revoked like the others.
3. **Link.** The bundle lists `resource_packages: [{sha256, size}]`. `resource_payloads` stays as the per-resource digest declaration that mandates are checked against (R-22).
4. **Fetch.** `GET /sync/v1/packages/{sha256}` (machine-authenticated, size-capped). Core verifies size and digest before reading, then installs with the existing package service (`install_update`, scope `organization`), which keeps the original resource IDs, so mandates resolve.
5. **Failure.** A package that is missing, oversized, has the wrong digest or isn't org-signed is never installed. Any mandate it would have satisfied reports `mandatory_resource_unavailable`, as it does today.
6. **Removal (implemented, R-27 item 4).** A package dropped from a later bundle archives its org resources. It never touches personal resources (SYNC 17.2).

## R-26 Recovery state and the recovery status report (derived from the specs)

`/sync/v1/recovery/status` reports Core's own recovery state to the organization. The endpoint table only names it, but the specs define the content:

1. **States** (CORE API 7.1, CORE DB 13): `healthy`, `degraded`, `unhealthy` and `recovery_required`, plus the restore stage `recovery_validation` (DB restore step 8). Startup integrity failures enter a named degraded or recovery state, never silent operation (`CORE.SYSTEM.RECOVERY_REQUIRED`). They include: schema, migration checksums, integrity check, policy sequence moved backward, an active bundle that isn't verified, inconsistent machine identity, and a broken audit chain.
2. **Restore** (DB 12, ARCH 23): restore into a temporary location, verify, switch atomically, start in recovery-validation mode, and resume only after validation. If a restore would move the policy sequence below the anti-rollback value held outside the database, authenticated resynchronization is required before org policy counts as current.
3. **Report triggers:**
   - entering or leaving `recovery_required`;
   - a completed restore, with the restored and previously known policy sequences;
   - a detected rollback;
   - a reinstall that restored the existing identity (SYNC 8.4);
   - renewal after a lapse that resumed sync without re-enrollment (HANDOFF 17).
4. **Content:** state, cause code, the failed checks by name, restored and last known policy sequences, whether resync is required, and the audit position. Codes and counters only, as with health (R-24).
5. **Subscription gating:** this is one of the minimum status operations still allowed while suspended (SYNC 23).

Built together with restore in Phase 12.

## R-27 Rule behavior matches the Standing Rules Database (owner decision, 2026-12-19)

The owner directed that rules behave exactly as in the Standing Rules Database (SRD) skill, plugin and dashboard. These SRD behaviors were adopted:

1. **Approval makes a full rule (implemented).** An agent's rule is a proposal: it is created `untrusted`, and a declared Tier 1 is indexed as Tier 2 (`tier1_requires_local_trust`). When a person (never an agent session) activates an untrusted, locally owned **draft**, that is approval. The resource becomes `locally_trusted` and keeps its declared tier, Tier 1 included. Approval is audited as `resource.trust_changed` with reason `approved`. An agent activating its own content is never approval. Reactivating inactive content is not approval either, so trust a person lowered deliberately is never silently restored. Organization content is never approved locally (R-22). Every trust change now re-derives the indexed tier in both directions (`EffectiveTierFor`). This replaces the earlier "level-3 agents author trusted content" design for Q5: no agent level can trust anything, and the person's approval is what makes a rule real.
2a. **Same matching engine (implemented).** Tier 2 query matching is a Go port of the Standing Rules Database engine (`internal/lexmatch`, data files copied from the skill). It replaces the old "every trigger term somewhere in the query" test:
   - Normalization: NFKC and case fold, contraction expansion, conservative plural folding with the irregular-plural table, clause boundaries at punctuation, stop words dropped for single terms.
   - Negation: a negated mention ("do not deploy") never triggers a positive term; "not only" is not a negation; contrast words and clause ends stop it.
   - Equivalence: only the curated vocabulary (149 entries; abbreviations, spelling and morphological variants, contextual synonyms that need their context) and a rule's own validated `equivalence_candidates`. `related_not_equivalent` never substitutes. No prefixes, substrings or similarity.
   - Rule metadata: the optional `retrieval.lexical` object (`trigger_terms`, `trigger_phrases`, `applicability.all_of/any_of/unless`, `context.required_terms`, `context_domains`, `equivalence_candidates`), validated when written (a trigger that is only stop words, or no trigger at all, is refused). Plain `triggers` still work through the same engine: one word is a trigger term, several words a trigger phrase, which now must be adjacent and in order inside one clause.
   - Priority stays numeric (0-1000, organization over local); SRD's HIGH/MED/LOW is not adopted. Tags serve as rule context where SRD uses the rule domain. SRD's AI-ingestion fields (canonical concepts, actions, prohibitions, explanation) are not carried.
   - Behavior change: a multi-word trigger used to match when its words appeared anywhere in the query; it now needs the phrase. Rules that want the old looseness list the words as separate `trigger_terms`.
2. **No Tier 2 cap (implemented).** Tier 2 is chosen by each rule's own match conditions (as SRD chooses by keyword match), so false positives are low and every match is returned by default. `DefaultResults` is now bounded only by the candidate limit; a caller may still pass `max_results` (at most 1000), and a capped set reports `result_limit` omissions. Mandatory (Tier 1) rules were never capped. Test: `TestNoDefaultTier2Cap`.
3. **Kill switch, Core half (implemented; the whole feature is not done until the Compliance Engine half exists).** The signed bundle's `policy.lockdown` is `{active, rule_text, reason}` (rule text up to 2000 bytes, default text if empty). While active, `policy.Source` (a) makes evaluation return `blocked` with one error `organization_lockdown` whose message is the rule text, with no mandatory or conditional resources (stage 3b), and (b) acts as the authorization `Restrictions` hook, denying `policy_blocked` every local resource write: create, import, revise, activate, deactivate, archive, delete, restore, quarantine, release, change trust, manage permissions, dependencies and collections. Reads, exports, acknowledgments and the system principal's policy sync stay open, so a later signed bundle with the switch off (or absent) lifts it, as SRD's `sync` does. Tests: `TestOrgLockdown`, `TestLockdownDeliversOnlyTheLockdownRule`. Difference from SRD: Synlibra signs the switch inside the bundle, so it cannot be forged or lifted by a local actor. The dashboard control, and the field it writes, remain Compliance Engine work (STATUS reminder).
4. **Withdrawn org rules stop applying (implemented).** This is R-25 item 6, built the SRD way: history is kept and personal resources are never touched. After each fetch, `Reconcile` compares the bundle's package list with the package->resource registry (`resource_provenance` rows imported by the system principal on organization resources, `storage.OrgPackageResources`). A resource whose every installing package has left the bundle is archived (audited `resource.state_changed`, by the system principal); a resource covered by any still-listed package is untouched; a package listed again reinstates its archived resources. State used is `archived`, not `deprecated`: Synlibra delivers deprecated resources with a warning, so a withdrawn Tier 1 rule would keep applying. The decision uses only the bundle's list, so a vault outage never archives anything. Test: `TestOrgPackageWithdrawal`.
5. **Expiry turns org rules off (implemented, opt-in per bundle).** The owner chose the SRD behavior over Synlibra's blocking default. A bundle signs the new freshness behavior `disable_organization_rules`; once freshness expires under it, evaluation drops every organization-authority candidate (omission `organization_policy_expired`), ignores mandates and restrictions, requires no acknowledgments, and reports `policy_stale`; local content keeps working. The other five behaviors are unchanged. Security note: this weakens restrictions on lapse, because an offline machine stops enforcing org rules. An organization chooses it knowingly by signing it, and Synlibra never applies it by default. Tests: `TestExpiredPolicyDisablesOrgRules`, `TestDisableOrgBehaviorPinned`.

Not adopted: SRD's HIGH/MED/LOW priority scale. Synlibra keeps numeric priority with organization-over-local precedence.

## Unresolved material decisions

None currently block implementation. Items that need product input before a
*release* (not before implementation) are tracked in `docs/STATUS.md` →
"Open product questions".

## R-28: Organization storage limit

The Dashboard spec reserves `policy.storage_restrictions` in the signed bundle but never defines an entry, and no spec states a size. The owner confirmed the intent: the limit is set in the Compliance system and pushed to end users through the signed bundle. Core therefore defines and enforces the entry; the number itself is the Compliance Engine's to choose per organization.

1. **Entry.** `{restriction_id, max_total_bytes}`; identifiers unique (1-256 bytes), `max_total_bytes` 1 to 2^50, at most 64 entries. The strictest entry wins. An absent or empty list means no cap.
2. **What counts.** The managed storage of local content only: every revision's content plus each referenced attachment blob, counted once (`storage.LocalStorageBytes`). Organization-owned content never counts, so a quota can never block a mandate or an org package install, and the system principal is exempt.
3. **Enforcement.** `resources.Service.checkQuota`, called from `writeRevision`, so create, revise and package import by people and agents are covered. A write that would pass the cap fails with `CORE.STORAGE.QUOTA_EXCEEDED` and details `limit_bytes`, `used_bytes`, `required_bytes`. Reads, existing content, deletion and lifecycle changes are never blocked. Revisions are immutable, so a revision always adds bytes.
4. **Lifting and expiry.** A later signed bundle with no entries lifts the cap. Under `disable_organization_rules` (R-27 item 5) the cap stops applying once freshness expires, like every other organization rule.
5. **Known limit.** A blob uploaded through a transfer is counted only once a revision references it; an unreferenced upload is bounded by the existing transfer limits, not by this cap.
6. **Compliance Engine half (pending, private repo).** A per-organization storage limit setting (and any plan tiers) that writes `policy.storage_restrictions` into signed bundles. Not built here.

Tests: `TestStorageQuota`, `TestStorageRestrictions`.
