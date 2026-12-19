# Synlibra Architecture and Technology Decisions

Status: Phase 0 baseline. The authoritative requirements live in `docs/specs/`.
This file records *how* they are implemented. Spec conflicts and their
resolutions are in `docs/SPEC_RECONCILIATION.md`.

## 1. Central purpose

Store resources once, share them across compatible agents, and inject only the
resources each call needs:

- **Tier 1 (always injected).** Mandatory resources are always included in
  every applicable call. They are never relevance-searched and never silently
  trimmed. If they do not fit the caller's budget, the result is
  `incomplete`/`blocked` with an explicit reason.
- **Tier 2 (search and match).** Conditional resources are evaluated
  deterministically against the request context (Matching spec `synlibra.match`
  v1.0, three-valued logic), together with a deterministic normalized
  term/phrase search. Matches are injected; non-matches stay stored.

`tier` is an attribute separate from resource `type` and `category`. No other
tiers exist.

## 2. Technology decisions (handoff §25.2)

| Concern | Decision | Rationale |
|---|---|---|
| Language | Go 1.27 (module `github.com/NMBR5sgit/Synlibra`) | Single static binary per platform. The API spec's suggested `cmd/`+`internal/` layout is native Go. Strong stdlib crypto (`crypto/ed25519`, `crypto/sha256`) and concurrency and context-cancellation primitives. No C toolchain required. |
| Database | SQLite via `modernc.org/sqlite` (pure Go) | DB spec mandates SQLite. A pure-Go driver gives reproducible builds without cgo (no gcc on the build host). |
| Windows IPC | Named pipe `\\.\pipe\synlibra-core-v1` via `github.com/Microsoft/go-winio` | A mature Microsoft-maintained library. It supports SDDL security descriptors. The client process identity is resolved via `GetNamedPipeClientProcessId` → process token → user SID (`golang.org/x/sys/windows`). |
| Unix IPC | Unix domain socket, owner-only directory/socket, `SO_PEERCRED`/`getpeereid` | API spec §2.3. |
| Crypto | stdlib `crypto/ed25519`, `crypto/sha256`, `crypto/rand` | Consistency audit: Ed25519, SHA-256. No third-party crypto. |
| Canonical JSON | In-repo RFC 8785 (JCS) implementation in `internal/canonjson` | Required for signatures and request hashes. The implementation is small enough to own and to test against RFC vectors. |
| Identifiers | UUIDv7 (`internal/ids`, own implementation on `crypto/rand`) | Consistency audit. Monotonic within a process. |
| Time | UTC RFC 3339 with millisecond precision (`2026-12-12T12:00:00.000Z`) | DB spec §2.3. |
| Config | JSON config file + validated struct, explicit defaults, bounded values | No framework is needed. Unknown keys are rejected. |
| Logging | stdlib `log/slog` JSON handler with a redaction policy | Structured, no dependency. |
| Schema validation | Hand-written typed validators in Go, with authoritative JSON Schemas in `schemas/`. Contract tests validate fixtures against both. | Avoids a heavy JSON-Schema runtime dependency while keeping schemas authoritative. |
| Strict JSON decode | Own token-level decoder: rejects duplicate keys, non-finite numbers, depth > 64, invalid UTF-8 | API spec §3.3. `encoding/json` does not reject duplicate keys. |
| Build | `go build ./...`. `scripts/*.ps1` and `Makefile` wrappers. CI runs GitHub Actions on windows/linux/macos. | Reproducible: `go.sum` locks dependencies, `-trimpath`. |
| Tests | stdlib `testing`. Integration tests use real SQLite files in `t.TempDir()` and real named pipes with unique names. | Real integration preferred over mocks (handoff §42). |

Supported platforms: Windows 10/11 amd64 is the primary platform and is
tested. Linux and macOS cross-compile, with their Unix socket transport
compiled in. They are **not claimed as tested** until the test suite runs on
those hosts (see `docs/STATUS.md`).

## 3. Process architecture

One Core process (`synlibra-core serve`) per user session owns:

- the SQLite database `<data>/core.db`, opened in WAL mode with
  `synchronous=FULL`, `foreign_keys=ON` and a 5 s busy timeout;
- the blob store `<data>/blobs/sha256/ab/cd/<hash>`;
- the IPC listener.

Agents, the CLI and adapters never open the database. They talk to Core over
authenticated IPC only (single authoritative owner, handoff §4). The CLI's
`synlibra-core <admin cmd>` subcommands also go through IPC whenever a server
is running. Offline administration (`init`, `migrate`, `check`) operates
directly on the database only while it holds the exclusive Core process lock.

Dashboard communication (Phase 10+) is a separate outbound HTTPS client inside
Core. It is never an inbound listener and never a runtime dependency for local
retrieval.

## 4. Module map (handoff §25.3)

```
cmd/synlibra-core            entry point: serve | init | migrate | check | version
cmd/synlibra-dashboard       (Phase 10+) reference Dashboard service, separate product
internal/
  errs          stable error registry (CORE.*), typed errors, safe messages
  ids           UUIDv7
  clock         RFC3339 UTC ms time; injectable clock for tests
  canonjson     RFC 8785 canonicalization + strict JSON decoding
  config        config load/validate/defaults
  logging       slog setup + redaction
  platform      OS paths, process lock
  features      canonical Core feature identifiers (pinned against the API's advertised set)
  storage       SQLite open, PRAGMAs, migrations, tx helper, integrity checks
  storage/blobs content-addressed blob store
  identity      principals, memberships, machines, agent instances, peer identity
  authorization permission registry, grants, decision procedure, generations
  audit         hash-chained audit events, change_log, sequences
  resources     resource envelope validation, lifecycle, revisions
  dependencies  dependency graph resolution
  rules         matching language: field registry, validation, three-valued evaluation, context, result statuses
  evaluation    evaluation pipeline: Tier 1/Tier 2 selection, dependencies, authority/conflicts, acknowledgments, budgets (R-17)
  packages      .synpkg read/write/validate/sign/import/export
  policy        trust anchors, policy snapshots, freshness, activation
  acknowledgments requirements + evidence verification
  transfers     chunked content transfer
  api           SCP 1.0 envelope, dispatcher, handlers, idempotency
  ipc           framing, windows named pipe, unix socket
  core          composition root: wires services, startup/shutdown
  agentkit      (Phase 9) agent integration common contract + Go client
  sync          (Phase 10) Core-side Dashboard enrollment/policy sync client
schemas/        authoritative JSON Schemas (api/1.0, resource, package, policy)
tests/          cross-module integration, contract and regression suites
```

### Dependency direction (enforced by review + `internal/archtest`)

```
cmd → core → api → {resources, rules, evaluation, packages, policy, acknowledgments, transfers, dependencies}
                  → {authorization, audit, identity} → storage → {errs, ids, clock, canonjson}
api → ipc (transport only, no business logic)
agentkit → (IPC client only; never imports storage/resources/rules)
```

Lower layers never import higher layers. `agentkit` may depend only on
`api/protocol`, `ipc` and `errs`. This enforces "adapters do not duplicate
Core logic".

## 5. Engineering conventions (handoff §25.5)

- **Errors:** `errs.E{Code, Message(safe), Retryable, Details, cause}`. Internal
  causes (SQL, paths) are logged with redaction and never returned. Every code
  is registered in `errs` and documented in `schemas/api/1.0/errors.json`.
- **Context:** every service method takes `context.Context`. API timeouts follow
  API spec §18. A timeout never aborts a committed-or-not-yet-decided
  transaction midway; transactions are short and run to completion or roll
  back.
- **Transactions:** `storage.WithTx(ctx, func(tx) error)` uses
  `BEGIN IMMEDIATE` for writers. Audit and change_log rows are written in the
  same transaction as the protected mutation, so an audit failure aborts the
  mutation (API spec §20).
- **IDs/time:** UUIDv7 text, lowercase. Timestamps are RFC3339 UTC with ms.
  Monotonic integer sequences are used for change_log/audit.
- **Serialization:** strict decode on all inbound JSON. Canonical JCS for
  hashes and signatures.
- **Cleanup:** `core.Service.Close()` drains connections and closes the DB.
  Tests use `t.Cleanup`.
- **No placeholder security:** unimplemented subsystems return
  `CORE.API.FEATURE_UNAVAILABLE` and are not advertised in capabilities.
