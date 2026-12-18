# Synlibra

**One shared library of rules and knowledge for all your AI agents.**

Every agent you use reads from the same standing rules, procedures and notes.
Write them once and every agent follows them, whether it is a coding
assistant, a chat client or an automation. Your agents stop drifting apart.
Everything stays on your machine.

Synlibra grew out of the Standing Rules Database skill and plugin and replaces
its functionality.

## How it works

Synlibra is a local-first shared-resource engine. A single per-user **Core**
process owns a SQLite database and a content-addressed blob store. It serves
agents over a local IPC endpoint (Windows named pipe / Unix socket) only.

Resources (standing rules, procedures, notes, collections, packages) are
retrieved in exactly two tiers:

- **Tier 1** is always injected and never silently trimmed.
- **Tier 2** is searched and matched deterministically against the task context.

Tier is independent of resource type and category.

## Quick start

```powershell
./scripts/build.ps1
bin/synlibra-core.exe init
bin/synlibra-core.exe check
bin/synlibra-core.exe serve
```

## Documentation

| Document | Contents |
|---|---|
| `docs/specs/` | Authoritative specifications (entry point: *Greenfield Implementation Instructions*) |
| `docs/ARCHITECTURE.md` | Technology decisions, module map, dependency direction |
| `docs/SPEC_RECONCILIATION.md` | Cross-spec conflicts and their resolutions (R-01…) |
| `docs/SECURITY.md` | Threat model and security foundation |
| `docs/CONTRACTS.md` | Schema and contract inventory |
| `docs/TRACEABILITY.md` | Requirements → code → tests |
| `docs/STATUS.md` | Phase status, test results, limitations, open questions |
| `docs/DEVELOPMENT.md` | Build, test and run instructions |

## License

MIT. See [LICENSE](LICENSE). The organizational oversight dashboard, Synlibra Compliance Engine, is a separate commercial product. Standalone Synlibra has every compliance feature turned off (see docs/SPEC_RECONCILIATION.md R-12).
