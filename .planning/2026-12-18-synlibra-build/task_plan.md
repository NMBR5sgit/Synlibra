# Task Plan: Synlibra greenfield implementation (handoff phases 0-12)

## Goal

Working, tested Go implementation of Synlibra Core (+ agent-integration common contract, Dashboard sync), following docs/ specs, with traceability/status docs in repo.

## Next Step

See "Current Phase". Each phase: implement -> test -> fix -> regression (`go test ./...`) -> update docs/STATUS.md + docs/TRACEABILITY.md -> commit.

## Current Phase

Phase 2 (close-out: blob reconciliation, crash-mid-write test), then Phase 3

## Phases

### Phase 0: Foundation (repo, arch doc, reconciliation, matrix, smoke test)
- **Status:** complete
### Phase 1: Core foundation (config, logging, errors, lifecycle)
- **Status:** complete
### Phase 2: DB + storage (schema, migrations, blobs, tx)
- **Status:** in_progress
### Phase 3: IPC + API foundation (named pipe, framing, peer auth, system.hello/health)
- **Status:** pending
### Phase 4: Principals + authorization
- **Status:** pending
### Phase 5: Resource lifecycle
- **Status:** pending
### Phase 6: Package standard (.synpkg)
- **Status:** pending
### Phase 7: Matching + rule evaluation
- **Status:** pending
### Phase 8: Complete Core API
- **Status:** pending
### Phase 9: Agent integration common contract
- **Status:** pending
### Phase 10: Dashboard enrollment + policy sync (Core side + reference test server)
- **Status:** pending
### Phase 11: Dashboard admin/compliance
- **Status:** pending
### Phase 12: Hardening
- **Status:** pending

## Decisions Made

| Decision | Rationale |
|----------|-----------|
| Go 1.27, module github.com/synlibra/synlibra | cmd/internal layout in API spec; single static binary; no gcc present |
| modernc.org/sqlite (pure Go) | no cgo toolchain; SQLite per DB spec |
| go-winio for named pipes | spec pipe \\.\pipe\synlibra-core-v1; peer identity via token |
| Authorization spec wins on permission_grants | DB spec allow/deny conflicts with positive-grant model |
| Wire Protocol spec envelope canonical (see docs/decisions) | decided in docs/SPEC_RECONCILIATION.md |

## Errors Encountered

| Error | Attempt | Resolution |
|-------|---------|------------|
