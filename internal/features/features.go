// Package features holds the canonical list of Core feature identifiers:
// the capabilities a resource document's compatibility.required_features may
// name and that the API advertises in system.hello. The list lives here so
// every entry point (the API server and the organization-sync pipeline)
// validates and advertises the same set; internal/api pins it against the
// features it derives from registered methods.
package features

// List returns the canonical feature identifiers, sorted. It is the exact
// set internal/api.Server advertises (pinned by TestFeaturesMatchAdvertised).
func List() []string {
	return []string{
		"acknowledgment",
		"agent.integration",
		"audit.read",
		"changes.read",
		"content.transfer",
		"maintenance.health",
		"package.export",
		"package.import",
		"permission.check",
		"policy.read",
		"resource.evaluate_rules",
		"resource.lifecycle",
		"resource.read",
		"resource.retrieve",
		"system.core",
	}
}
