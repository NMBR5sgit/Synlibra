# Progress

## 2026-12-18
- Read all 14 spec docs (moved to docs/specs/). Decisions in docs/SPEC_RECONCILIATION.md (R-01..R-08) + R-09/R-10 below.
- R-09: AUTHZ error codes (AUTHZ.*/AUTHN.*) travel as error.details.reason_code; wire code stays CORE.*.
- R-10: retrieval profile (tier/priority/matching/triggers) = Core-local revision metadata (resource_revisions.retrieval_json) for ALL types; standing_rule derives from payload.rule; imported content cannot self-declare tier 1 authority.
- Go 1.27.4; modernc sqlite v1.64.0; go-winio. No gcc.
- Done: errs, ids(UUIDv7), clock, canonjson(JCS+strict), config, logging(redaction), platform(win/unix lock, private dir), storage (db, migrate w/ checksum+backup, settings, principals, machines, agents, audit hash chain, change_log). Tests green.
- Next: storage blobs + resources/revisions/index/dependencies/grants/policy; then core bootstrap + cmd + smoke test; docs TRACEABILITY/STATUS/DEVELOPMENT/CONTRACTS.
- Phase 0+1 complete: blobs store, resources/revisions/index/deps/collections/blob refs, grants (+cascade revoke), policy_state anti-rollback, core.Open bootstrap (system+owner principal, machine, settings, init audit), cmd synlibra-core (version/init/check/migrate/serve), archtest layering, smoke test with real binary. Docs: STATUS, TRACEABILITY, CONTRACTS, DEVELOPMENT, README; R-09/R-10 in SPEC_RECONCILIATION. CI + scripts + Makefile.
- Regression 2026-12-18: 56 passed / 0 failed; gofmt+vet clean.
- Next: Phase 2 close-out (blob reconciliation, crash test), then Phase 3 IPC.
- Phase 2 complete: storage/integrity.go (DB �10 blob recovery + �13 startup checks, named healthy/degraded/recovery_required, FK violations reported not fatal), core.Backup/VerifyBackup + CLI backup/verify-backup, kill-mid-write crash test (re-exec helper). Restore deferred to Phase 8.
- Root cause noted: a test holding the single writer conn while failing deadlocks d.Close (wal_checkpoint). Always defer conn.Close().
- Regression: 62 passed / 0 failed.
- Phase 3 complete: internal/ipc (framing, named pipe with protected DACL + PID->token SID peer auth + server identity check on dial, Unix socket 0700/0600 + SO_PEERCRED/LOCAL_PEERCRED, fail-closed elsewhere), internal/api/protocol (strict SCP 1.0 envelope, client), internal/api (server: sessions, hello negotiation, dispatch, limits, idle/frame/method timeouts, busy, panic safety, graceful drain), system.hello/health/capabilities, core.Instance.Serve, CLI -endpoint, schemas/api/1.0 (envelope, 3 methods, generated errors.json) with sync tests, archtest no-network-listener guard (probe-verified).
- Findings: GetNamedSecurityInfo rejects \\.\pipe\ paths (use GetSecurityInfo on a client handle); a frame-body deadline after the header defeats slow senders; set idle deadline BEFORE checking closed to avoid a shutdown race.
- Regression: 91 passed / 0 failed.
- Phase 4 complete: internal/authorization (registry, AUTHZ 11.2 decision order, scopes, authority, capability, delegation/revoke with in-tx audit, generation-keyed LRU cache bounded by grant-chain expiry, wire-error mapping R-08/R-09), migration 0002 (authz generation triggers on insert/update of grants/principals/memberships/agents/machines/resources/policy), owner baseline grants, async denial auditor in core, API dispatch Public/SelfAuthorized enforcement + agent-claim refusal, permission.check + schema. R-11 documents gap decisions.
- Bugs found by tests: spoofed-identity denials violated audit FK (claimed IDs now in details; auditor isolates bad records); Phase 1 blob race on Windows (sharing violation misreported as BLOB.CORRUPT) fixed with per-digest commit lock + correct error classification (3/400 -> 0/1000).
- Regression: 117 passed / 0 failed; linux/darwin vet clean.
- R-12 product boundary recorded (MIT Synlibra vs paid Compliance Engine, kept out of this repo; standalone = compliance off; SRD replaced, reference only). Added MIT LICENSE (was missing).
- docs/SETTINGS_LAYOUT.md: standalone settings = capability toggles; permissions hidden; defaults pending owner confirmation.
- SETTINGS_LAYOUT: org role bundles for Compliance Engine incl. Legal (legal holds, Dashboard 19).
- SETTINGS_LAYOUT: Compliance Engine task areas (Dashboard 29) with Machines split out as its own task (owner direction).
- R-13: enrollment via SYNLIBRA_ORG_ENROLLMENT env var (or CLI), read at init and each start; state persisted in Core; var change/removal never unenrolls, reported as enrollment_config_changed -> Compliance Engine incident + escalation. Phase 10.
- SETTINGS_LAYOUT: departments = team scope with own assets; Department Admin bundle; full bundle set covering Dashboard 5 permission areas (Main Admin, Dept Admin, Curator, Contributor, Viewer, Machine Manager, People Manager, Incident Manager, Auditor, Legal, Security & Keys, Billing).
- R-14: people<->machines many-to-many; machine / installation (per OS user Core) / person; time-bounded links; acknowledgments per person; shared OS account = department/group assignment only. Phase 10 adds installation identity.
- Bundles: Machine Manager renamed Device Manager; Legal excludes release; new Legal Hold Release add-on bundle.
