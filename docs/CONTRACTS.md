# Contract and schema inventory

Authoritative contracts crossing a process or persistence boundary. Each one
has an owner package, a source spec section and a version. "Planned" entries
become concrete files in the phase listed.

## Persistence

| Contract | Location | Spec | Version | Status |
|---|---|---|---|---|
| SQLite schema | `internal/storage/migrations/0001_initial.sql` | DB §4-5, AUTHZ §5.1/§15, reconciliation R-02..R-04, R-10 | schema v1 | Implemented |
| Migration registry | `schema_migrations` (version, id, SHA-256 checksum) | DB §7 | v1 | Implemented |
| Blob layout | `<data>/blobs/sha256/ab/cd/<sha256>` | DB §2.2, §10 | v1 | Implemented |
| Audit hash chain | `sha256(prev_hash ‖ JCS(event without event_hash))` | DB §9 | v1 | Implemented |
| Core settings keys | `internal/storage/settings.go` constants | DB §4.1 | v1 | Implemented |
| Configuration file | `internal/config` (strict JSON, unknown keys rejected) | Handoff §25.6 | 1 | Implemented |

## Local API (SCP 1.0)

| Contract | Location | Spec | Status |
|---|---|---|---|
| Frame format (4-byte BE length, limits) | `internal/ipc` | API §2-3 | Implemented |
| Request/response envelope | `schemas/api/1.0/envelope.json`, `internal/api/protocol` | API §3-4, R-01 | Implemented (schema ↔ decoder sync test) |
| Error codes | `internal/errs/registry.go` → `schemas/api/1.0/errors.json` | API §19, R-08, R-09 | Implemented; `errors.json` generated, golden-tested |
| Method params/results | `schemas/api/1.0/methods/*.json` | API §6-18 | `system.hello`/`health`/`capabilities` and `permission.check` implemented; every registered method must have a schema (test), and the `permission.check` permission enum must equal the authorization registry (test). Rest in Phases 5-9 |
| Idempotency | `idempotency_records` table | API §17 | Table implemented; logic in Phase 8 |
| Transfers | `transfers` table, `internal/transfers` | API §13 | Table implemented; logic in Phase 8 |

## Resources and packages

| Contract | Location | Spec | Status |
|---|---|---|---|
| Resource envelope | `schemas/resource/1.0/resource.json` | RPS §4-6, §17 | Phase 5 |
| Payload types (standing_rule, …) | `schemas/resource/1.0/payloads/*.json` | RPS §7 | Phase 5 |
| Retrieval profile | `resource_revisions.retrieval_json` | R-10 | Column implemented; validation in Phase 5 |
| Package manifest (`.synpkg`) | `schemas/package/1.0/manifest.json` | RPS §10, R-07 | Phase 6 |
| Matching language `synlibra.match` 1.0.0 | `internal/rules` | MATCH §4-6 | Phase 7 |

## Organization

| Contract | Location | Spec | Status |
|---|---|---|---|
| Policy bundle | `schemas/policy/1.0/bundle.json`, `policy_bundles` table | Dashboard specs, DB §4.14 | Table implemented; Phase 10 |
| Enrollment protocol | `internal/sync` | Dashboard specs | Phase 10 |

## Rules

- Schemas use JSON Schema 2020-12. Go validators are hand-written and
  contract tests check fixtures against both the validator and the schema.
- Schema changes are additive within a major version. Breaking changes need a
  new major version path (`schemas/<area>/2.0/`) and a migration.
- Migrations are append-only. An applied migration's checksum must never
  change; the Core refuses to start if it does (`CORE.DB.INTEGRITY_FAILURE`).
