# Task Plan: Synlibra greenfield implementation (handoff phases 0-12)

## Goal

Working, tested Go implementation of Synlibra Core (+ agent-integration common contract, Dashboard sync), following docs/ specs, with traceability/status docs in repo.

## Next Step

See "Current Phase". Each phase: implement -> test -> fix -> regression (`go test ./...`) -> update docs/STATUS.md + docs/TRACEABILITY.md -> commit.

## Current Phase

Phase 12 (hardening) COMPLETE — 12a–12e plus batch 1 (health policy currency, vault-outage retry, v3→v5 upgrade test, doc corruption repair, doc refresh; a26e08c/852f42f/a3f18f3), batch 2 (audit-chain concurrency test, INV-5 benchmarks; 54cffa0) and batch 3 (CI bring-up: actions/checkout@v7 for the SHA-256 repo + TestPipeDACL LA-alias fix; 5de7458/0b6368d). CI is now GREEN on Windows, Linux (incl. race) and macOS — the first successful runs ever for this repo (checkout@v4 had failed every run since the SHA-256 conversion; actions/checkout#1843). Next: R-25 §6 removal/archival follow-up (separate focused work), then bundle storage/client restrictions + enforcement settings, then open product questions.

## Phases

### Phase 0: Foundation (repo, arch doc, reconciliation, matrix, smoke test)
- **Status:** complete
### Phase 1: Core foundation (config, logging, errors, lifecycle)
- **Status:** complete
### Phase 2: DB + storage (schema, migrations, blobs, tx)
- **Status:** complete
### Phase 3: IPC + API foundation (named pipe, framing, peer auth, system.hello/health)
- **Status:** complete
### Phase 4: Principals + authorization
- **Status:** complete
### Phase 5: Resource lifecycle
- **Status:** complete
### Phase 6: Package standard (.synpkg)
- **Status:** complete
### Phase 7: Matching + rule evaluation
- **Status:** complete
### Phase 8: Complete Core API
- **Status:** complete (retrieval, governance and maintenance API, blob GC; pushed)
### Phase 9: Agent integration common contract
- **Status:** complete (agent registration, session binding, heartbeat; pushed 46cd015)
### Phase 10: Dashboard enrollment + policy sync (Core side + reference test server)
- **Status:** complete
### Phase 11: Dashboard admin/compliance (separate repo: Synlibra-Compliance-Engine)
- **Status:** pending (owner approved separate repo; local scaffold pushed e8efb6d)
### Phase 12: Hardening (restore, recovery state + /sync/v1/recovery/status, trust-change method, org vault R-25)
- **Status:** complete (12a–12e: 23e0693, 536a135, 61c64d3, 1c25e08, 7eebc36; batch 1: a26e08c, 852f42f, a3f18f3; batch 2: audit concurrency + INV-5 benchmarks, 54cffa0; batch 3: CI green on win/linux/macos, 5de7458, 0b6368d)

## Decisions Made

| Decision | Rationale |
|----------|-----------|
| Go 1.27, module github.com/NMBR5sgit/Synlibra | cmd/internal layout in API spec; single static binary; no gcc present |
| modernc.org/sqlite (pure Go) | no cgo toolchain; SQLite per DB spec |
| go-winio for named pipes | spec pipe \\.\pipe\synlibra-core-v1; peer identity via token |
| Authorization spec wins on permission_grants | DB spec allow/deny conflicts with positive-grant model |
| Wire Protocol spec envelope canonical (see docs/decisions) | decided in docs/SPEC_RECONCILIATION.md |

## Errors Encountered

| Error | Attempt | Resolution |
|-------|---------|------------|

- [ ] REMINDER (owner request 2026-12-19): kill switch has two halves. Core half (bundle lockdown field + enforcement + tests) is built here; the dashboard Kill Switch control, its signed-bundle writer, audit entry and end-to-end test belong in the PRIVATE repo NMBR5sgit/Synlibra-Compliance-Engine and must still be done by me. Do not report the kill switch complete until both halves exist.
