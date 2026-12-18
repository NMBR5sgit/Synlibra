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

## Unresolved material decisions

None currently block implementation. Items that need product input before a
*release* (not before implementation) are tracked in `docs/STATUS.md` →
"Open product questions".
