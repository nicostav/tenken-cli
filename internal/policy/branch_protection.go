package policy

import (
	"fmt"
	"path"
	"slices"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// SelectBranches returns the subset of names matching any of p's
// branch_protection.patterns glob patterns (path.Match syntax, e.g.
// "release/*"), i.e. the branches EvaluateBranchProtection should run
// against.
func SelectBranches(names []string, p Policy) []string {
	var matched []string
	for _, name := range names {
		for _, pat := range p.BranchProtection.Patterns {
			if ok, _ := path.Match(pat, name); ok {
				matched = append(matched, name)
				break
			}
		}
	}
	return matched
}

// EvaluateBranchProtection checks one collected branch's protection
// settings against p, returning one Finding per checklist item this
// replaces (CI-CD_Testing_Checklist_v0.53.xlsx, "Source Code & Repo
// Config": Branch Protection enabled, Direct Pushes Disabled, Merge
// Requests Reviewed, Stale Review Dismissal, Admin Branch Protection
// Enforcement, Force Push Prevention, Protected Branch Deletion
// Restricted, Signed Commit Enforcement; plus "Pipeline Config Changes
// are Reviewed" via require_code_owner_reviews).
func EvaluateBranchProtection(collected *scm.BranchProtection, p Policy) []Finding {
	if collected.Unknown {
		return []Finding{{
			Check:  "branch_protection",
			Target: collected.Branch,
			Status: StatusUnknown,
			Detail: fmt.Sprintf("could not read branch protection: %s", collected.UnknownReason),
		}}
	}

	bp := p.BranchProtection
	var findings []Finding
	// add skips straight to a not_applicable Finding, without running
	// pass/detail at all, for any check named in collected.UnsupportedChecks
	// -- see scm.BranchProtection's doc comment. checkSuffix is the part
	// after "branch_protection." (e.g. "allow_force_pushes"), matching how
	// UnsupportedChecks names them.
	add := func(checkSuffix string, pass bool, detail string) {
		check := "branch_protection." + checkSuffix
		if slices.Contains(collected.UnsupportedChecks, checkSuffix) {
			findings = append(findings, Finding{Check: check, Target: collected.Branch, Status: StatusNotApplicable})
			return
		}
		status := StatusPass
		if !pass {
			status = StatusFail
		} else {
			detail = ""
		}
		findings = append(findings, Finding{Check: check, Target: collected.Branch, Status: status, Detail: detail})
	}

	add("required", collected.Protected == bp.Required,
		fmt.Sprintf("protected=%v, policy requires %v", collected.Protected, bp.Required))

	// The remaining settings only exist once protection is actually
	// enabled -- an unprotected branch can't meaningfully fail
	// "dismiss_stale_reviews" etc., so skip them rather than false-failing
	// on GitHub's zero-value defaults for a setting that doesn't apply.
	if !collected.Protected {
		return findings
	}

	add("require_pull_request", collected.RequirePullRequest == bp.RequirePullRequest,
		fmt.Sprintf("require_pull_request=%v, policy requires %v", collected.RequirePullRequest, bp.RequirePullRequest))

	if bp.RequirePullRequest {
		add("required_approving_review_count", collected.RequiredApprovingReviewCount >= bp.RequiredApprovingReviewCount,
			fmt.Sprintf("required_approving_review_count=%d, policy requires >= %d", collected.RequiredApprovingReviewCount, bp.RequiredApprovingReviewCount))

		add("dismiss_stale_reviews", collected.DismissStaleReviews == bp.DismissStaleReviews,
			fmt.Sprintf("dismiss_stale_reviews=%v, policy requires %v", collected.DismissStaleReviews, bp.DismissStaleReviews))

		add("require_code_owner_reviews", collected.RequireCodeOwnerReviews == bp.RequireCodeOwnerReviews,
			fmt.Sprintf("require_code_owner_reviews=%v, policy requires %v", collected.RequireCodeOwnerReviews, bp.RequireCodeOwnerReviews))
	}

	add("enforce_admins", collected.EnforceAdmins == bp.EnforceAdmins,
		fmt.Sprintf("enforce_admins=%v, policy requires %v", collected.EnforceAdmins, bp.EnforceAdmins))

	add("allow_force_pushes", collected.AllowForcePushes == bp.AllowForcePushes,
		fmt.Sprintf("allow_force_pushes=%v, policy requires %v", collected.AllowForcePushes, bp.AllowForcePushes))

	add("allow_deletions", collected.AllowDeletions == bp.AllowDeletions,
		fmt.Sprintf("allow_deletions=%v, policy requires %v", collected.AllowDeletions, bp.AllowDeletions))

	add("require_signed_commits", collected.RequireSignedCommits == bp.RequireSignedCommits,
		fmt.Sprintf("require_signed_commits=%v, policy requires %v", collected.RequireSignedCommits, bp.RequireSignedCommits))

	return findings
}
