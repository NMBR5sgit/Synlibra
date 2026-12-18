# Development and build instructions

## Requirements

- Go 1.27+ (module `github.com/NMBR5sgit/Synlibra`). No C toolchain: SQLite is
  the pure-Go `modernc.org/sqlite` build (SQLite >= 3.45 enforced at open).
- Windows 10+/Server 2019+, Linux or macOS. Primary development host: Windows.

## Common commands

| Task | PowerShell | make |
|---|---|---|
| Build | `./scripts/build.ps1` | `make build` |
| Unit + integration tests | `./scripts/test.ps1` | `make test` |
| Fast tests (skip binary smoke) | `go test -short ./...` | `make test-short` |
| Race detector (needs cgo; CI Linux only) | n/a | `make race` |
| Vet + format check | `./scripts/lint.ps1` | `make lint` |
| Full regression (all phases) | `./scripts/regression.ps1` | `make regression` |

Binaries are written to `bin/` with `-trimpath` and the version stamped via
`-ldflags "-X main.Version=<git describe>"`.

## Running locally

```powershell
go run ./cmd/synlibra-core init      # creates %LOCALAPPDATA%\Synlibra\data
go run ./cmd/synlibra-core check     # integrity, FK, migration checksum, audit chain
go run ./cmd/synlibra-core serve     # runs until Ctrl+C
go run ./cmd/synlibra-core check -data-dir C:\tmp\synlibra-test   # isolated dir
```

Configuration is optional JSON (`-config file`); unknown keys, duplicate keys
and out-of-range values are rejected (`CORE.CONFIG.INVALID`). See
`internal/config/config.go` for every key, default and range.

## Test conventions

- Real SQLite databases in `t.TempDir()`; no mocks for storage.
- `TestSmokeBinary` builds the real binary and runs init → serve → lock check →
  kill → check (crash-safety smoke).
- `internal/archtest` enforces the dependency direction in
  `docs/ARCHITECTURE.md` and that only `internal/storage` imports SQL drivers.
  New packages must be added to its rank table.
- Never weaken or delete a valid test. Failing tests are fixed at the root
  cause, then the phase and earlier-phase regression suites are re-run.
- Test principals and fixtures exist only in `_test.go` files; there is no
  unauthenticated or test-mode access in production code.

## Editing gotchas (tooling)

Some editing tools corrupt `\uXXXX` escape sequences in source literals. When a
Go string literal needs such an escape, build it with `string(rune(92))` or
write the file with PowerShell.
