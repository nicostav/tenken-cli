package policy

import (
	"fmt"

	ghinternal "git.disroot.org/nicostav/tenken-cli/internal/github"
)

// Status is the outcome of evaluating one policy check against collected
// data.
type Status string

const (
	// StatusPass means the collected value satisfies the policy.
	StatusPass Status = "pass"
	// StatusFail means the collected value violates the policy.
	StatusFail Status = "fail"
	// StatusUnknown means the collection layer could not verify the
	// setting (e.g. a 403 from insufficient token scope). This must never
	// collapse into StatusPass or StatusFail: "couldn't verify" and
	// "verified non-compliant" are different findings for an audit.
	StatusUnknown Status = "unknown"
)

// Finding is one policy check's result.
type Finding struct {
	Check string `json:"check"`
	// Target identifies which item within a repo this finding is about --
	// a branch name, environment name, runner name, secret/variable name,
	// etc. Empty for org-level or whole-repo checks that have only one
	// possible result.
	Target string `json:"target,omitempty"`
	Status Status `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// EvaluateOrgActionsPermissions checks a collected org Actions permissions
// policy against the configured requirement.
func EvaluateOrgActionsPermissions(collected *ghinternal.OrgActionsPermissions, p Policy) Finding {
	const check = "org_actions_permissions"

	if collected.Unknown {
		return Finding{
			Check:  check,
			Status: StatusUnknown,
			Detail: fmt.Sprintf("could not read org Actions permissions: %s", collected.UnknownReason),
		}
	}

	if collected.AllowedActions != p.Org.AllowedActions {
		return Finding{
			Check:  check,
			Status: StatusFail,
			Detail: fmt.Sprintf("allowed_actions is %q, policy requires %q", collected.AllowedActions, p.Org.AllowedActions),
		}
	}

	return Finding{Check: check, Status: StatusPass}
}
