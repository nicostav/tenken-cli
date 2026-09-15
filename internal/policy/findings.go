package policy

import (
	"fmt"

	"git.disroot.org/nicostav/tenken-cli/internal/pipelines"
	"git.disroot.org/nicostav/tenken-cli/internal/scm"
	"git.disroot.org/nicostav/tenken-cli/internal/secrets"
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
	// StatusNotApplicable means the provider being audited has no such
	// setting at all (e.g. Forgejo has no deployment-environments
	// concept) -- the check was never asked, as opposed to StatusUnknown
	// (asked and refused) or a genuine pass/fail. See scm's package doc
	// comment. This must never collapse into StatusUnknown or a
	// pass/fail either, for the same audit-accuracy reason.
	StatusNotApplicable Status = "not_applicable"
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

	// SecretScan is the raw scan match a check=="secret_scanning.finding"
	// fail Finding was derived from (nil for every other Finding, and for
	// a clean/unknown secret scan). It's excluded from JSON -- the raw
	// match already appears in RepoReport.SecretScan, so this would just
	// duplicate it -- and exists purely so the terminal summary can render
	// a grouped-by-file, linked detail view without re-deriving which raw
	// match a given Finding came from, or re-implementing this package's
	// ignore_rules filtering in the report layer.
	SecretScan *secrets.Finding `json:"-"`

	// PipelineScan is the raw poutine match a
	// check=="pipeline_scanning.finding" fail Finding was derived from --
	// same purpose and same exclusion-from-JSON reasoning as SecretScan
	// above, just for internal/pipelines instead of internal/secrets.
	PipelineScan *pipelines.Finding `json:"-"`
}

// EvaluateOrgActionsPermissions checks a collected org Actions permissions
// policy against the configured requirement.
func EvaluateOrgActionsPermissions(collected *scm.OrgActionsPermissions, p Policy) Finding {
	const check = "org_actions_permissions"

	if collected.NotApplicable {
		return Finding{Check: check, Status: StatusNotApplicable, Detail: collected.NotApplicableReason}
	}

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
