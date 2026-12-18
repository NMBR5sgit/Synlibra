package resources

// Lifecycle transitions (ARCH §6.3, DB §4.7, R-15). Each permitted transition
// names the permission that authorizes it. Quarantine, release, deletion and
// restore need their own sensitive permissions, so an ordinary lifecycle
// permission can never perform them (API §9.3). Any transition not listed is
// rejected with CORE.RESOURCE.INVALID_STATE and audited.
var transitions = map[string]map[string]string{
	"draft": {
		"pending_validation": "resource.revise",
		"active":             "resource.activate",
		"archived":           "resource.archive",
	},
	"pending_validation": {
		"draft":    "resource.revise",
		"active":   "resource.activate",
		"archived": "resource.archive",
	},
	"active": {
		"inactive":   "resource.deactivate",
		"deprecated": "resource.deactivate",
		"archived":   "resource.archive",
	},
	"inactive": {
		"active":     "resource.activate",
		"deprecated": "resource.deactivate",
		"archived":   "resource.archive",
	},
	"deprecated": {
		"active":   "resource.activate",
		"inactive": "resource.deactivate",
		"archived": "resource.archive",
	},
	// Unarchiving returns to inactive; activation is a separate decision.
	"archived": {
		"inactive": "resource.archive",
	},
	// Release from quarantine never re-activates directly.
	"quarantined": {
		"inactive": "resource.release_quarantine",
	},
	// Restore of a tombstone returns to inactive.
	"deleted": {
		"inactive": "resource.restore",
	},
}

func init() {
	for from, to := range transitions {
		if from == "deleted" {
			continue
		}
		to["deleted"] = "resource.delete"
		if from != "quarantined" {
			to["quarantined"] = "resource.quarantine"
		}
	}
}

// TransitionPermission returns the permission that authorizes from -> to, or
// "" when the transition is invalid.
func TransitionPermission(from, to string) string { return transitions[from][to] }

// Transitions returns a copy of the transition table (documentation, tests).
func Transitions() map[string]map[string]string {
	out := map[string]map[string]string{}
	for f, m := range transitions {
		out[f] = map[string]string{}
		for t, p := range m {
			out[f][t] = p
		}
	}
	return out
}

// usableStates are the states in which a dependency or collection member
// resolves (MATCH §7.4: deprecated only with a warning).
var usableStates = map[string]bool{"active": true, "deprecated": true}
