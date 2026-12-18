# Synlibra Security Architecture (foundation)

Implements handoff §25.6. This document states the assumptions that the code
enforces. If code and this document disagree, that is a defect.

## 1. Trust boundaries

| Boundary | Inside | Outside | Control |
|---|---|---|---|
| Core process | Core code, DB, blob store, private keys | Everything else | OS file ACLs on the data dir (owner-only) |
| IPC endpoint | Authenticated local principals | Other users, network | Pipe DACL / socket perms + OS peer credential check |
| Agent instance | Registered adapter with granted capabilities | Unregistered processes of the same user | `agent.register` requires permission; capabilities are granted by Core, never claimed |
| Policy | Snapshots signed by an enrolled org signing key | Unsigned/other-tenant data | Ed25519 verification against a trust anchor established at enrollment |
| Packages | Verified inventory + optional signature from a trusted publisher | Package-claimed keys | A package can never introduce its own trust anchor |

## 2. Local process identity and authenticated IPC

- **Windows:** the named pipe `\\.\pipe\synlibra-core-v1` is created with
  `FILE_FLAG_FIRST_PIPE_INSTANCE`, so Core refuses to start if another process
  already owns the name (squatting/replacement defence). The DACL is
  `D:P(D;;GA;;;NU)(A;;GA;;;<owner-SID>)(A;;GA;;;SY)`: network logons are
  denied, and only the owning user and LocalSystem are allowed.
  Remote pipe clients are rejected (`PIPE_REJECT_REMOTE_CLIENTS`).
- On every accepted connection Core calls `GetNamedPipeClientProcessId`,
  opens the process (`PROCESS_QUERY_LIMITED_INFORMATION`), reads the token
  user SID and maps it to a `local_user` principal. Client-supplied names are
  never identity proof.
- **Unix:** the socket directory is created `0700` and verified to be owned by
  the user and not a symlink. The socket is `0600`. Peer credentials come
  from `SO_PEERCRED` (Linux) or `getpeereid` (macOS).
- The first message on a connection must be `system.hello`. A connection that
  fails authentication receives `CORE.API.AUTHENTICATION_FAILED` and is
  closed.
- **No TCP listener exists**, and no configuration option creates one.

### Same-user processes

The OS cannot distinguish two processes of the same user. Core therefore
treats OS identity as *the user* and uses agent registration (API §5) to grant
agent capabilities. `agent.register` requires the `agent.register` permission.
The local installation owner holds it via the system baseline. Granted
capability levels above 1 (advisory) require an explicit approval by the owner
(`synlibra-core agent approve`). A connecting process can never self-assert
level 2/3. This limitation is documented, not hidden.

## 3. Test-only access

There is **no** unauthenticated or bypass mode in production code. Tests
connect through the real pipe as the real current user. Test-only helpers
live in `_test.go` files or `internal/testutil`, which is imported only from
tests (enforced by `internal/archtest`).

## 4. Secrets and keys

- Private keys (machine identity key, optional local publisher signing key)
  are stored under `<data>/keys/`. On Windows they are protected with DPAPI
  (`CryptProtectData`, user scope). On Unix they use `0600` files. Private
  material is never logged, never returned over IPC and never included in
  backups unless explicitly requested by an admin.
- Organizational trust anchors are public keys only.

## 5. Input limits

| Limit | Value |
|---|---|
| Request frame | 1 MiB (zero-length rejected) |
| Response frame | 4 MiB |
| JSON nesting depth | 64 |
| Duplicate JSON keys | rejected |
| Non-finite numbers | rejected |
| Unknown params on security-sensitive methods | rejected |
| Transfer chunk | 256 KiB |
| Transfer total | 256 MiB |
| Transfer lifetime | 15 min (bounded config 1–60 min) |
| Inline resource content | 64 KiB (larger → blob) |
| Frame read deadline | 30 s per frame once its first byte has arrived (slow-loris defence) |
| Concurrent connections | 64 (configurable, bounded) |

## 6. Logging

- Logged: request_id, principal_id, agent_instance_id, method, result code,
  duration.
- Never logged: params/content, prompts, secrets, keys, tokens, raw SQL
  errors in responses.
- The redaction policy is implemented in `internal/logging` and unit tested.

## 7. Failure handling

Fail closed: if authorization, audit write or policy verification fails, the
protected operation is not committed. Integrity failures move Core to
`degraded` or `recovery_required` health, and the API refuses mutations while
in `recovery_required`.

## 8. Tenant / machine identity (later phases)

The machine identity key (Ed25519) is generated at first init. Enrollment
(Phase 10) binds `tenant_id` + `machine_id` + org signing trust anchors. A
policy snapshot whose tenant_id or machine scope does not match is rejected.
Sequence numbers are tenant-wide and strictly increasing; rollback is
rejected.
