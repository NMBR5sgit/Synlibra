# Progress

## 2026-12-18
- Read all 14 spec docs (moved to docs/specs/). Decisions in docs/SPEC_RECONCILIATION.md (R-01..R-08) + R-09/R-10 below.
- R-09: AUTHZ error codes (AUTHZ.*/AUTHN.*) travel as error.details.reason_code; wire code stays CORE.*.
- R-10: retrieval profile (tier/priority/matching/triggers) = Core-local revision metadata (resource_revisions.retrieval_json) for ALL types; standing_rule derives from payload.rule; imported content cannot self-declare tier 1 authority.
- Go 1.27.4; modernc sqlite v1.64.0; go-winio. No gcc.
- Done: errs, ids(UUIDv7), clock, canonjson(JCS+strict), config, logging(redaction), platform(win/unix lock, private dir), storage (db, migrate w/ checksum+backup, settings, principals, machines, agents, audit hash chain, change_log). Tests green.
- Next: storage blobs + resources/revisions/index/dependencies/grants/policy; then core bootstrap + cmd + smoke test; docs TRACEABILITY/STATUS/DEVELOPMENT/CONTRACTS.
