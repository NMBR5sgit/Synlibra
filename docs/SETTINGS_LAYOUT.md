# Settings layout (Synlibra, MIT)

Owner direction (2026-12-18): end users of Synlibra have few settings. Most of
the settings surface is choosing which capabilities to use; many users will
never need most of them.

## Principles

- **Working by default.** After install, the basics work without any setup:
  Tier 1 injection, Tier 2 matching, and local agents.
- **Settings are capability toggles.** Every optional capability is one on/off
  switch with a one-line description. When a capability is off, its settings,
  commands and screens are hidden, not shown as disabled.
- **No permission editing in standalone mode.** The local owner holds all
  authority (R-11). Grants, scopes and delegation stay internal. They appear
  only under an "Advanced" section, or through the CLI.
- **No compliance settings in standalone mode** (R-12). On an enrolled
  machine, organization-set values appear read-only, labeled "Set by your
  organization".
- **Turning a capability off never deletes data.** It hides or stops the
  capability. Removing data is a separate, confirmed action.

## Always on (not toggles)

- Tier 1 rules (always injected) and Tier 2 rules (matched).
- Local agent connections.
- Database integrity checks.

## Optional capabilities (draft; defaults to confirm)

| Capability | Default | Notes |
|---|---|---|
| Scheduled backups | On | Interval and retention are its only settings |
| Package import / export (`.synpkg`) | Off | Share rule sets between machines or people |
| Third-party packages and publisher trust | Off | Requires package import; trust-anchor management |
| Standing Rules Database import | Off | One-time migration of SRD rules into `standing_rule` resources |
| Collections | Off | Group resources |
| Dependencies between resources | Off | |
| Multiple agents with separate capability levels | Off | When off, every connected agent gets the default level |
| Audit log viewer | Off | Audit is always recorded. This switch only shows the viewer |
| Organization enrollment | Off | Connects to a Synlibra Compliance Engine. Turning it on is the only way compliance features appear |

## Organization role bundles (Synlibra Compliance Engine)

These apply only in org mode and live in the Compliance Engine dashboard, not
in standalone Synlibra. Each bundle is a named set of permissions, and
assigning one creates ordinary grants. Raw permissions stay under "Advanced".

| Bundle | Purpose |
|---|---|
| Org Admin | Manage the organization: seats, members, roles, mandatory rules, enrollment |
| Curator | Manage organizational rules: create, revise, activate, archive, quarantine |
| Contributor | Propose and revise organizational rules |
| Viewer | Read organizational rules and policy |
| Auditor | Read-only access to audit, acknowledgments and compliance reports |
| **Legal** | Legal holds and preservation (Dashboard spec §19). Create holds, expand their scope, and make chain-of-custody exports that leave held records unchanged. Receives legal-hold notifications. Releasing or narrowing a hold is a separate release-level permission. It is in the bundle by default and can be removed to require a second person |

Legal holds are a separate administrative area (Dashboard §19). They never
expire on their own, survive termination of the subscription, and override
ordinary retention cleanup. Every access and change is audited.

## Implementation notes

- Capability flags are stored in Core settings (`core_settings`).
  `system.capabilities` reports them, so agents and UIs hide what is off.
- A disabled capability's API methods return a clear "capability disabled"
  error, never a permission error. This is planned for Phase 8, when the
  method set is complete.
