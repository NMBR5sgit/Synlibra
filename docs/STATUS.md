# Synlibra implementation status

Last updated: 2026-12-18. Roadmap: Consolidated Implementation Handoff §25-37.

## Phase status

| Phase | Scope | Status |
|---|---|---|
| 0 | Foundation: repo, architecture, reconciliation, matrix, contracts, security foundation, build/test infra, smoke test | **Complete** |
| 1 | Core foundation: config, logging, errors, lifecycle | **Complete** (built with Phase 0) |
| 2 | DB + storage: schema v1, migrations, blobs, transactions, integrity checks, backup | **Complete** (restore → Phase 8 maintenance API) |
| 3 | IPC + API foundation | **Complete**: pipe/socket with OS peer auth, framing, SCP 1.0 envelope, `system.hello`/`health`/`capabilities`, schemas |
| 4 | Principals + authorization | Storage only (principals, memberships, grants) |
| 5 | Resource lifecycle | Storage only (resources, revisions, index, deps, collections) |
| 6 | Package standard | Not started |
| 7 | Matching + rule evaluation (Tier 1 / Tier 2) | Not started |
| 8 | Complete Core API | Not started |
| 9 | Agent integration contract | Not started |
| 10 | Dashboard enrollment + policy sync | Not started (policy_state storage + anti-rollback trigger exist) |
| 11 | Dashboard admin/compliance | Not started |
| 12 | Hardening | Not started |

## Latest test results

`./scripts/regression.ps1` on Windows 11, Go 1.27.4, 2026-12-18:
**91 passed, 0 failed**, `gofmt` + `go vet` clean (also `GOOS=linux`/`darwin` vet).
Fifteen packages, including the real-binary smoke test (build → init → serve →
real API hello/health over the pipe → endpoint-squatting refusal → lock
contention → kill → check) and a kill-mid-write crash test (82 commits before SIGKILL; all
atomic, integrity healthy after reopen).

## Known limitations

- Unix socket tests (`TestSocketPermissions`, `TestSocketRefusesUnsafePaths`, SO_PEERCRED)
  compile and vet locally but only execute in Linux/macOS CI.
- Only the owning OS user is admitted to the endpoint. Additional local users and
  service principals need an admin path (Phase 4).
- `system.health` reports policy as `not_configured` until Phase 6/10 policy exists.
- The race detector needs cgo, so it runs only in Linux CI, not on this host.
- The audit hash chain is tamper-evident, not tamper-proof (DB spec §9). A
  broken chain is reported by `check` (exit 1) and logged at startup. It does
  not block startup.
- Orphan blob files (written before a transaction that never committed) are
  reported by `check` but not deleted. Deletion waits for GC with a grace period (Phase 8).
- Migration upgrade is tested with synthetic v2 migrations. Testing against a real
  prior-version database becomes possible once schema v2 exists.
- The machine fingerprint is a random value created at init. Hardware binding
  is deferred to Phase 10 (enrollment).
- Packages without a layer in `internal/archtest` fail the architecture test.
  This is intentional: add each new package to the rank table.

## Remaining work (next)

1. Phase 4: authorization decision procedure, permission registry, generations,
   cache invalidation, `permission.check`, wiring authz into API dispatch.
2. Phases 5-12 per the handoff. Restore (DB spec §12 steps 1-9) lands with
   the maintenance API in Phase 8.

## Open product questions (needed before release, not before implementation)

1. Should Tier 1 have a hard size budget, and if so what happens when the
   budget is exceeded? The specs say Tier 1 is never silently trimmed, so the
   current design returns `incomplete` with a warning rather than truncating.
2. Should the default owner display name come from the OS account name (current
   behavior) or be asked for at init?
3. Should organization-scoped Tier 1 rules from a Dashboard bypass local
   owner opt-out? The specs imply yes for mandatory policy. Confirm.
4. Which signing-key distribution model should be used for third-party
   package publishers (Phase 6 trust anchors)?
