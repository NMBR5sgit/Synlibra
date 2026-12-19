# Synlibra implementation status

Last updated: 2026-12-18. Roadmap: Consolidated Implementation Handoff §25-37.

## Product boundary (R-12)

- **Synlibra** (this repository) is open source under the MIT license.
  Standalone use has every compliance feature off, as in the Standing Rules
  Database skill/plugin. Synlibra replaces SRD's functionality. SRD is a
  reference only: Synlibra has no dependency on it and shares no code with it.
- **Synlibra Compliance Engine** is a separate paid product: the org oversight
  web dashboard.
  - Hosted: per seat, in tiers of 1-50, 51-100 and 101+.
  - Self-hosted: the same dashboard in Docker.
  - Its code is not in this repo. Phases 10-11 deliver only the open
    enrollment/policy-sync protocol and the Core-side client.

## Phase status

| Phase | Scope | Status |
|---|---|---|
| 0 | Foundation: repo, architecture, reconciliation, matrix, contracts, security foundation, build/test infra, smoke test | **Complete** |
| 1 | Core foundation: config, logging, errors, lifecycle | **Complete** (built with Phase 0) |
| 2 | DB + storage: schema v1, migrations, blobs, transactions, integrity checks, backup | **Complete** (restore → Phase 8 maintenance API) |
| 3 | IPC + API foundation | **Complete**: pipe/socket with OS peer auth, framing, SCP 1.0 envelope, `system.hello`/`health`/`capabilities`, schemas |
| 4 | Principals + authorization | **Complete**: single engine (`internal/authorization`), §11 decision order, registry, scopes, authority, capability, delegation, revocation, generation triggers, decision cache, audit, `permission.check`, API dispatch enforcement |
| 5 | Resource lifecycle | **Complete**: RPS envelope + 10 payload validators, lifecycle transition table, immutable revisions with CAS, dependencies/collections with cycle checks, attachments, trust-gated retrieval profile, `synlibra.match` static validation, SemVer, idempotency, seven `resource.*` API methods + schemas (R-15) |
| 6 | Package standard | **Complete**: `.synpkg` archive inspection (RPS 3.3 path rules and limits, ZIP-bomb safe), strict manifest + digest + inventory, Ed25519 signatures with trust anchors (person-only CLI), two-step validate/import (`copy` with identity remapping, `install_update` with confirmed expected changes), atomic commit with provenance, self-validating deterministic export, chunked content transfer, seven `content.*`/`package.*` API methods + schemas, schema v3 (R-16) |
| 7 | Matching + rule evaluation (Tier 1 / Tier 2) | **Complete**: `synlibra.match` three-valued evaluation, verified context, status registry, evaluation pipeline (`internal/evaluation`): Tier 1 with declared unknown behavior, deterministic Tier 2, authorized transitive dependencies, authority/conflicts/supersession, acknowledgment requirements, byte budgets, integrity/validity re-checks, snapshot reads, audit (R-17). API methods in Phase 8 |
| 8 | Complete Core API | **Complete**: resource.retrieve, resource.evaluate_rules, acknowledgment.get_status/submit, policy.get_status/get_requirements, changes.get_since, audit.get_events, maintenance.health_check + schemas, blob GC (synlibra-core gc) (R-18) |
| 9 | Agent integration contract | **Complete**: agent.register (person-only, delegated scoped grants, level 1), agent.get_status, agent.heartbeat, envelope session binding with machine/person/status checks, synlibra-core agent-set-level, schemas (R-19) |
| 10 | Enrollment + policy sync (open protocol + Core client; MIT) | **Done for the Core client** (R-20, R-21): signed bundle verification, anti-rollback, atomic activation, freshness, requirement source, invitation enrollment, TLS 1.3 sync client, audit upload with durable acknowledgment, backoff, subscription states. Organization rules override local settings and always win conflicts; bundle mandatory resources and resource restrictions are enforced (R-22). Credential renewal with proof of key possession and organization key rotation, revocation and recovery are implemented (R-23). Machine health reports are sent each cycle (R-24). Restore is implemented (DB A12 steps 1-9, R-26 anti-rollback). Recovery status report is sent each cycle (R-26). Resource trust-change method is implemented (R-26). Org vault packages are fetched, digest-verified and installed as organization content through the package import pipeline, with a `package` publisher trust role and per-digest dedupe (R-25 §1-5). **Remaining:** R-25 §6 removal/archival, storage/client restrictions and enforcement settings (stored, not enforced) |
| 11 | Compliance Engine integration contract (server is the separate paid product, R-12) | **Complete for this repo**: the sync client is the integration contract (Phase 10); the server is the separate Compliance Engine repository |
| 12 | Hardening | **Complete**: verified restore (12a), recovery status report (12b), resource.trust_change (12c), org vault hook (12d), org vault fetch + install (12e), policy currency in system.health, migration upgrade tests (v1→v5), vault-outage retry and audit-chain concurrency tests, performance benchmarks (INV-5). CI confirms platform builds and the race suite on GitHub |

## Latest test results

`./scripts/regression.ps1` on Windows 11, Go 1.27.4, 2026-12-18:
**272 passed, 0 failed**, `gofmt` + `go vet` clean (also `GOOS=linux`/`darwin` vet).
CI (`.github/workflows/ci.yml`) runs gofmt + vet, the full suite on Windows,
Linux and macOS, and the race suite on Linux. Checkout uses
`actions/checkout@v7`: the repository is SHA-256, and checkout v4 fails on
SHA-256 repositories with "couldn't find remote ref" (actions/checkout#1843;
SHA-256 support landed in v6.0.3). Every CI run before this fix failed at
checkout, so the suite had never run on GitHub; it now does.
Twenty-two packages. Performance (INV-5) is measured by `go test -bench .`:
on the benchmark host (AMD Ryzen 9 9950X3D) a full evaluation over 130 seeded
resources (10 Tier 1 rules + 120 Tier 2 facts, all context fields known) takes
~9.4 ms reference-only and ~17.8 ms with content delivery, producing a
~134 KB canonical presentation (~35k tokens at 4 bytes/token); rule-expression
evaluation is 0.2-2.2 µs per document including re-validation.
Phase 12 added verified restore tests (round trip, rollback flagging,
refusals, audit, protected anti-rollback value), recovery status report tests (content,
refusal, edge states), `resource.trust_change` coverage, and the organization package
install suite: a full sync cycle that installs a signed org package under its original
identifier in the organization scope and dedupes a second cycle, refusal cycles for a
corrupt-digest and an unsigned package, a vault-outage cycle that retries and installs
after recovery, and `package` publisher key rotation rules (policy-only management, no
policy-key lockout counting, no reuse). Also: policy currency in `system.health`
(active/stale/expired), the schema-v3→v5 upgrade path (sync tables, credential
columns, acknowledgment trigger), and the audit hash chain under concurrent
appends. The canonical feature
list is pinned against the API's advertised features. Phase 7 added evaluator tests (every operator, three-valued logic, null/missing/empty,
normalization, invalid definitions, context rejection and limits, status mappings) and engine tests on a
real database (Tier 1 unknown behaviors, Tier 2 order, triggers, explicit IDs, exclusions, authorization
filtering, dependency chains and limits, tampered content, validity and lifecycle, conflicts and
supersession across authority and owners, budget overflow, acknowledgments, freshness, determinism,
audit). Mutation checks killed all 9 mutants of the key guarantees (integrity, supersession validity,
unknown Tier 1, overflow, authorization filter, verified-only acknowledgments, untrusted presentation,
conflict resolution, overridden lower authority); the cross-owner supersession test was added after a
mutant initially survived. Phase 6 added archive tests for every RPS 18 package case
(tampering, path traversal, absolute and case-colliding paths, symlinks, ZIP bombs, limits),
a manifest/signature schema sync test, service tests across independent Core installations
(export and copy, install/update with confirmation, external dependencies, atomic failure,
preserved prior revision, every signature outcome, authorization), transfer tests (geometry,
duplicates, ownership, digest, expiry, lost storage), an API end-to-end package round trip
over the real pipe with idempotent replay, and CLI trust/signing-key tests. Mutation checks
confirmed the copy remapping and activation-invariant tests fail when the code is broken.
Phase 5 added validation tests for every payload type and
rejection rule, service tests against a real SQLite database and the real
authorization engine (lifecycle table, conflicts, agent trust, dependencies,
cycles, list pagination), a schema-to-validator sync test, and end-to-end API
tests over the real pipe (idempotent replay and conflict). Phase 4 added an authorization suite against a real SQLite
database covering every AUTHZ §17 group, a concurrency test (no allow after
revocation commit), API tests over the real pipe, and core denial-audit
tests. Regression found and fixed a Phase 1 race: concurrent identical blob
puts on Windows hit a sharing violation that was misreported as
`CORE.BLOB.CORRUPT`. It reproduced in about 3 of 400 runs before the fix and
0 of 1000 after. The suite includes the real-binary smoke test (build → init → serve →
real API hello/health over the pipe → endpoint-squatting refusal → lock
contention → kill → check) and a kill-mid-write crash test (82 commits before SIGKILL; all
atomic, integrity healthy after reopen).

## Known limitations

- Unix socket tests (`TestSocketPermissions`, `TestSocketRefusesUnsafePaths`, SO_PEERCRED)
  compile and vet locally but only execute in Linux/macOS CI; the race
  detector needs cgo, so it also runs only in Linux CI.
- Only the owning OS user is admitted to the endpoint. No admin path exists yet
  for admitting additional local users or service principals.
- Acknowledgment requirements and organizational restrictions come only from
  verified organization policy; a standalone install has neither.
- Bundle storage/client restrictions and enforcement settings are validated
  and stored but not yet enforced (R-22 remainder).
- `system.health` distinguishes policy currency (`not_configured`, `active`,
  `stale`, `expired` = subscription terminated) but does not re-check the
  active bundle's own expiration window between syncs.
- Blob reclamation only happens when `synlibra-core gc` runs: unreferenced
  content is marked first and removed only after a 30-minute minimum grace
  period; orphan files are reported by `check` and removed by `gc`.
- Denial audit records are written asynchronously (R-11). If the 1024-entry
  queue overflows, records are dropped and counted (`Instance.AuditStats`) and a
  warning is logged. Allowed protected changes are always audited in their own
  transaction.
- The audit hash chain is tamper-evident, not tamper-proof (DB spec §9). A
  broken chain is reported by `check` (exit 1) and logged at startup. It does
  not block startup.
- The machine fingerprint is a random value created at enrollment. Hardware
  binding is not implemented.
- `resource.list` continuation tokens are sealed with a per-process key, so they
  become invalid when Core restarts (the client restarts the listing).
- Packages without a layer in `internal/archtest` fail the architecture test.
  This is intentional: add each new package to the rank table.

## Remaining work (next)

1. (done) R-25 §6 withdrawal: see R-27 item 4.
2. Bundle storage/client restrictions and enforcement settings (stored, not
   enforced).
3. R-27 follow-ups (owner: rules behave like the Standing Rules Database):
   withdrawn org rules are archived (item 4, DONE), expiry turns org (item 5, DONE as an opt-in bundle behavior)
   rules off (item 5, DONE), and the kill switch (item 3, Core half DONE; see the reminder below).
4. **REMINDER - kill switch, the Compliance Engine half.** Core will only get
   the lockdown field in the signed bundle, its enforcement (evaluation returns
   only the lockdown rule, local writes frozen until a bundle lifts it) and its
   tests. The other half is in the PRIVATE repo
   NMBR5sgit/Synlibra-Compliance-Engine (R-12: never put it here): a dashboard
   Kill Switch control per organization, the signed-bundle field it writes, an
   audit entry for who engaged or lifted it, and an end-to-end test against
   Core. Do not mark the kill switch done until that repo's half is built.
   Same private-repo REMINDER for the storage limit (R-28): a per-organization
   storage cap setting that writes `policy.storage_restrictions` into signed
   bundles. Core enforces it already.
5. Product questions are answered (section below); no owner input is outstanding.

## Product questions (answered by the owner)

1. Tier 1 size budget: none. A Tier 1 set that does not fit returns
   `incomplete` with a warning, never a silent trim.
2. Default owner display name: the OS account name.
3. Organization Tier 1 rules win over local opt-out and local content (R-22).
   Standalone mode has no organizational rules at all (R-12).
4. Third-party package publishers: trust anchors are added manually by the
   person.
5. Agent-created content becomes trusted only by person approval, which makes
   it a full rule at its declared tier (R-27 item 1).
6. Accepted as a documented limitation (see Known limitations).
7. Optional capability defaults: confirmed (backups On, the rest Off); see
   `docs/SETTINGS_LAYOUT.md`.
