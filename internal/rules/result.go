package rules

// Evaluation statuses (MATCH §15.3).
const (
	StatusComplete             = "complete"
	StatusOptionalOmissions    = "complete_with_optional_omissions"
	StatusBlocked              = "blocked"
	StatusMandatoryOverflow    = "mandatory_context_overflow"
	StatusMandatoryIncomplete  = "mandatory_context_incomplete"
	StatusConflict             = "conflict"
	StatusDegraded             = "degraded"
	StatusFailed               = "failed"
	EvaluationResultVersion    = "1.0.0"
	RetrieveComplete           = "complete"
	RetrieveCompleteWarnings   = "complete_with_warnings"
	RetrieveIncomplete         = "incomplete"
	RetrieveBlocked            = "blocked"
	DecisionAllow              = "allow"
	DecisionDeny               = "deny"
	DecisionRequireAck         = "require_acknowledgment"
	DecisionReviewRequired     = "review_required"
	DecisionIncomplete         = "incomplete"
	DecisionConflict           = "conflict"
	statusRankUnknownIsFailure = 0
)

// statusSeverity orders statuses when several apply: the most severe wins.
// A block outranks everything but a failure; an incomplete mandatory set
// outranks a conflict among the rules that were found, because the missing
// rules could change the conflict.
var statusSeverity = map[string]int{
	StatusComplete:            1,
	StatusOptionalOmissions:   2,
	StatusDegraded:            3,
	StatusMandatoryOverflow:   4,
	StatusConflict:            5,
	StatusMandatoryIncomplete: 6,
	StatusBlocked:             7,
	StatusFailed:              8,
}

// Worse returns the more severe of two statuses. Unknown statuses count as
// failures.
func Worse(a, b string) string {
	sa, sb := statusSeverity[a], statusSeverity[b]
	if sa == statusRankUnknownIsFailure {
		return StatusFailed
	}
	if sb == statusRankUnknownIsFailure {
		return StatusFailed
	}
	if sb > sa {
		return b
	}
	return a
}

// RetrieveStatus maps an evaluation status to the resource.retrieve
// vocabulary (API §8.3, R-06). Only complete evaluations map to complete
// statuses; every mandatory shortfall is incomplete and every prohibition
// blocked, so a transport success never disguises them (MATCH §15.5).
func RetrieveStatus(s string) string {
	switch s {
	case StatusComplete:
		return RetrieveComplete
	case StatusOptionalOmissions, StatusDegraded:
		return RetrieveCompleteWarnings
	case StatusBlocked, StatusConflict:
		return RetrieveBlocked
	}
	return RetrieveIncomplete
}

// Decision maps an evaluation status to the resource.evaluate_rules
// vocabulary (API §8.4, R-06). ackBlocked selects require_acknowledgment for
// a block caused only by acknowledgment requirements.
func Decision(s string, ackBlocked bool) string {
	switch s {
	case StatusComplete, StatusOptionalOmissions, StatusDegraded:
		return DecisionAllow
	case StatusBlocked:
		if ackBlocked {
			return DecisionRequireAck
		}
		return DecisionDeny
	case StatusConflict:
		return DecisionConflict
	}
	return DecisionIncomplete
}

// Permissive reports whether an adapter may proceed on a decision (API §8.4:
// deny, require_acknowledgment, incomplete and conflict are non-permissive;
// review_required needs a person and is not permission either).
func Permissive(decision string) bool { return decision == DecisionAllow }
