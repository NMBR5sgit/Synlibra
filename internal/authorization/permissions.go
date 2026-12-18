// Package authorization is the single authoritative authorization engine of
// Synlibra Core (AUTHZ spec §21). Every protected operation, from every entry
// point, calls Engine.Authorize; no other package makes permission decisions.
//
// Model (AUTHZ §5, R-02): positive grants only (permission_grants). Denial
// comes from default-deny, revocation, expiry, identity status, scope
// mismatch, lifecycle state, agent capability and mandatory organizational
// restrictions. There are no wildcard permissions and no role labels.
package authorization

import "sort"

// Scope types (AUTHZ §6.1) plus "resource" for resource-specific grants.
const (
	ScopeResource     = "resource"
	ScopeUser         = "user"
	ScopeAgent        = "agent"
	ScopeMachine      = "machine"
	ScopeTeam         = "team"
	ScopeOrganization = "organization"
	ScopeGlobal       = "global"
)

// Lifecycle states that make a resource unusable for most operations.
var defaultBlockedStates = []string{"deleted", "quarantined"}

// Permission is a registered permission (AUTHZ §5.2). Unknown names are
// rejected (§5.2 last paragraph, §5.3).
type Permission struct {
	Name string
	// ResourceTargeted permissions act on an existing resource.
	ResourceTargeted bool
	// Protected permissions are system-level: never delegable by ordinary
	// principals (§9.2) and never served from cache.
	Protected bool
	// Sensitive permissions always re-evaluate authoritative state (§13.4).
	Sensitive bool
	// OrgControlled permissions on organization-owned resources require an
	// organization- or system-sourced grant; a local grant is not enough
	// (§7.3).
	OrgControlled bool
	// MinCapability is the agent capability level the operation needs (§8.2).
	MinCapability int
	// AllowedStates restricts the target's lifecycle state (nil = every state
	// except deleted and quarantined).
	AllowedStates []string
}

var registry = map[string]*Permission{}

func reg(p Permission) {
	if p.MinCapability == 0 {
		p.MinCapability = 1
	}
	q := p
	registry[p.Name] = &q
}

var allButDeleted = []string{"draft", "pending_validation", "active", "inactive", "archived", "quarantined", "deprecated"}

func init() {
	res := func(name string, extra Permission) {
		extra.Name, extra.ResourceTargeted = name, true
		reg(extra)
	}
	res("resource.read", Permission{})
	res("resource.revise", Permission{OrgControlled: true})
	res("resource.activate", Permission{OrgControlled: true})
	res("resource.deactivate", Permission{OrgControlled: true})
	res("resource.archive", Permission{OrgControlled: true})
	res("resource.delete", Permission{OrgControlled: true, Sensitive: true, AllowedStates: allButDeleted})
	res("resource.restore", Permission{OrgControlled: true, Sensitive: true, AllowedStates: []string{"deleted"}})
	res("resource.quarantine", Permission{OrgControlled: true, Sensitive: true,
		AllowedStates: []string{"draft", "pending_validation", "active", "inactive", "archived", "deprecated"}})
	res("resource.release_quarantine", Permission{OrgControlled: true, Sensitive: true, AllowedStates: []string{"quarantined"}})
	res("resource.change_trust", Permission{OrgControlled: true, Sensitive: true})
	res("resource.manage_permissions", Permission{OrgControlled: true, Sensitive: true, AllowedStates: allButDeleted})
	res("resource.export", Permission{OrgControlled: true})
	res("dependency.manage", Permission{OrgControlled: true})

	for _, n := range []string{"resource.list", "resource.create", "resource.import", "collection.manage",
		"acknowledgment.view", "acknowledgment.record", "principal.view", "policy.view"} {
		reg(Permission{Name: n})
	}
	for _, n := range []string{"principal.manage", "agent.register", "agent.manage", "audit.read",
		"maintenance.run", "backup.create"} {
		reg(Permission{Name: n, Sensitive: true})
	}
	// System-level: restore replaces the whole database; policy.sync is the
	// Dashboard channel. Neither is delegable by ordinary principals.
	reg(Permission{Name: "backup.restore", Sensitive: true, Protected: true})
	reg(Permission{Name: "policy.sync", Sensitive: true, Protected: true})
}

// Lookup returns the registered permission or nil.
func Lookup(name string) *Permission { return registry[name] }

// Names returns every registered permission name, sorted.
func Names() []string {
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (p *Permission) stateAllowed(state string) bool {
	if p.AllowedStates == nil {
		for _, s := range defaultBlockedStates {
			if s == state {
				return false
			}
		}
		return true
	}
	for _, s := range p.AllowedStates {
		if s == state {
			return true
		}
	}
	return false
}
