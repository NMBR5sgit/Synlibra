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

## Optional capabilities (defaults confirmed by the owner)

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
| Organization enrollment | Off | Connects to a Synlibra Compliance Engine. It is the only way compliance features appear. Enroll at install or later by setting `SYNLIBRA_ORG_ENROLLMENT` to the admin's enrollment code, or with `synlibra-core enroll <code>` (R-13). Removing the variable later does not unenroll; the change is reported to the org |

## Compliance Engine task areas

The dashboard is organized by task, not by system component. This follows the
work areas in Dashboard §29 with one owner-directed change: "People and
machines" is split into two areas. Machines is its own task, because people
and machines are many-to-many (R-14). One machine can be shared by several
people, and one person can use several machines. Each area links to the
other: a person's page lists their machines, and a machine's page lists its
people.

| Task area | What it covers | Spec |
|---|---|---|
| Overview | Problems that need action, not decorative metrics | Dashboard §17, §29 |
| Rules & policies | Organizational resources and mandatory requirements | Dashboard §8-9 |
| People & roles | Members, employee lifecycle, role bundles, org admins | Dashboard §5, §11 |
| **Machines** | See the list below | Dashboard §10, §17; Dashboard API §8-9, §16-18; AUTHZ §12.4 |
| Acknowledgments | Required disclosures and their status | Dashboard §12 |
| Incidents & corrective actions | Incidents and the corrective actions taken | Dashboard §15 |
| Legal holds | Holds, scope, preservation exports | Dashboard §19 |
| Audit & reports | Audit events and compliance reports | Dashboard §21 |
| Administration & licensing | Seat tier, billing, license (self-hosted: license only) | Dashboard §24 |

The Machines area covers:
- Enrollment and enrollment credentials.
- Assigning a machine to an employee, and moving it to another employee or
  team.
- Health: healthy, degraded, unhealthy, unknown or offline. A machine that has
  not reported recently is never shown as healthy.
- Policy sync status.
- Revocation.

Rules for the Machines area:
- An employee leaving, or a machine moving to a new employee, revokes the old
  assignment's org access before the new one is active.
- Revoking a machine invalidates its organizational authority and its agents.
  It never deletes personal resources.
- Health reports never include prompts, conversations or secrets.

On the Synlibra side, a standalone install has one machine and no Machines
settings. An enrolled install shows only read-only enrollment status (org
name, last sync, health) and a "leave organization" action, if policy allows
leaving.

## Organization role bundles (Synlibra Compliance Engine)

These apply only in org mode and live in the Compliance Engine dashboard, not
in standalone Synlibra. Dashboard §5 asks for granular permissions plus
"permission groups as reusable convenience templates". These bundles are those
templates.
- Assigning a bundle creates ordinary grants, scoped to the whole organization
  or to one department. Raw permissions stay under "Advanced".
- Main Admins can create custom bundles.
- A bundle is a template, not a separate authority. Editing a bundle never
  silently changes grants already made from it. Existing grants are reapplied
  only when an admin explicitly confirms.

### Departments

Departments (for example Payroll, Engineering or Sales) are the organization's
teams. They use the existing `team` scope (AUTHZ §6). Each department has its
own assets: rules, policies, packages and acknowledgments, owned at team
scope. Members and machines are assigned to one or more departments. A
department or team transfer updates the policy and acknowledgments that apply
(Dashboard §11, Dashboard API §17.4).

- Organization-wide mandatory rules apply to every department. A department
  can add to them but cannot weaken them (AUTHZ §7).
- A department admin sees and manages only their own department. Navigation
  is permission-aware with clear scope indicators (Dashboard §29), so other
  departments' assets do not appear at all.

### Sub-departments

Departments nest to any depth, for example Engineering → Platform → Storage.
The same model scales from a small business to a very large organization:
- A small business uses no departments, or one flat level.
- A large organization builds the hierarchy it needs.
- No separate product tier or mode is involved.

- **Membership flows upward.** A Platform member is also an Engineering
  member, so Engineering policy applies to Platform. This is already
  implemented (`GroupsOf`, transitive). Cycles are rejected by a DB trigger.
- **A disabled sub-department cuts the chain.** Its members stop inheriting
  the parent's membership and policy, and stop receiving the parent's grants.
  Fixed and tested (`TestDisabledGroupCutsTransitiveMembership`).
- **Policy stacks down the tree:** organization, then department, then
  sub-department. Each level can add requirements but cannot weaken a
  mandatory requirement from above (AUTHZ §7).
- **Administration flows downward.** A Department Admin of Engineering manages
  Platform and Storage. An admin of Platform cannot manage Engineering or
  sibling sub-departments.
  - Delegation stays within the delegator's subtree and authority (§5).
  - Phase 10 requirement: a `team`-scope grant must cover descendant teams.
    Today it matches only the exact team, which is fail-closed.
- **Moving a sub-department** to a new parent is an audited policy change.
  Members' applicable policy and acknowledgments are recomputed, and
  acknowledgments that remain valid are kept (Dashboard API §17.4).

### Bundles

Each bundle can be granted organization-wide or for a single department. The
exceptions are Main Admin, Security & Keys, and Billing, which are always
organization-wide.

| Bundle | Purpose | Dashboard §5 areas |
|---|---|---|
| **Main Admin** | Everything, including delegating Main Admin. There must always be at least one active Main Admin, and an operation that would leave none is rejected (§5) | All |
| **Department Admin** | Runs one department: its members, machines, rules and policies, acknowledgments, incidents and reports. Can delegate department bundles within that department only, never beyond their own authority (§5). Cannot change organization-wide rules, billing, keys or legal holds | User/machine, resource/policy, acknowledgment, incident, audit/reporting, delegation (department scope) |
| Curator | Manage rules and policies: create, revise, activate, archive, quarantine | Resource/policy |
| Contributor | Propose and revise rules | Resource/policy (limited) |
| Viewer | Read rules and policy | Resource/policy (read) |
| **Device Manager** | Enroll, assign, transfer and revoke machines; view health. Manages machines without full Main Admin authority. Can be granted for one department | Machine administration |
| People Manager (HR) | Onboarding and departures, department transfers, acknowledgment campaigns | User administration, acknowledgments |
| Incident Manager | Triage incidents (including enrollment tampering, R-13) and track corrective actions | Incident management |
| Auditor | Read-only access to audit, acknowledgments and compliance reports | Audit/reporting |
| **Legal** | Legal holds and preservation (Dashboard §19). Create holds, expand their scope, and make chain-of-custody exports that leave held records unchanged. Receives legal-hold notifications. Does **not** include release: not every legal admin has release authority | Legal holds, retention, exports |
| **Legal Hold Release** | Add-on to Legal. Release a hold or narrow its scope (Dashboard §19: release-level authority, audited, Main Admins and legal-hold admins notified). Granted per person, separately from Legal, so an organization chooses who can release | Legal holds (release) |
| Security & Keys | Encryption and key configuration, and administrative recovery | Encryption/key configuration, recovery |
| Billing | Seat tier, invoices, license (self-hosted: license only) | Licensing and billing |

Organization-settings permissions belong only to Main Admin.

Legal holds are a separate administrative area (Dashboard §19). They never
expire on their own, survive termination of the subscription, and override
ordinary retention cleanup. Every access and change is audited.

## Implementation notes

- Capability flags are stored in Core settings (`core_settings`).
  `system.capabilities` reports them, so agents and UIs hide what is off.
- A disabled capability's API methods return a clear "capability disabled"
  error, never a permission error. This is planned for Phase 8, when the
  method set is complete.
