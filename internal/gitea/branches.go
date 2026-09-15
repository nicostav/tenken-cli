package gitea

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// giteaBranch mirrors the fields this tool uses from Forgejo's Branch
// schema.
type giteaBranch struct {
	Name string `json:"name"`
}

// ListBranches lists every branch name in owner/repo, across all pages.
func (c *Client) ListBranches(ctx context.Context, owner, repo string) (*scm.BranchList, error) {
	var names []string
	for page := 1; ; page++ {
		var branches []giteaBranch
		path := fmt.Sprintf("/repos/%s/%s/branches?page=%d&limit=%d",
			url.PathEscape(owner), url.PathEscape(repo), page, pageLimit)
		resp, err := c.get(ctx, path, &branches)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &scm.BranchList{Unknown: true, UnknownReason: apiErrorMessage(err)}, nil
			}
			return nil, fmt.Errorf("list branches for %s/%s: %w", owner, repo, err)
		}
		for _, b := range branches {
			names = append(names, b.Name)
		}
		if len(branches) < pageLimit {
			break
		}
	}
	return &scm.BranchList{Names: names}, nil
}

// giteaBranchProtection mirrors the fields this tool uses from Forgejo's
// BranchProtection schema. Several GitHub branch-protection concepts have
// no field here at all -- see unsupportedBranchProtectionChecks below.
type giteaBranchProtection struct {
	EnablePush            bool `json:"enable_push"`
	ApplyToAdmins         bool `json:"apply_to_admins"`
	DismissStaleApprovals bool `json:"dismiss_stale_approvals"`
	RequiredApprovals     int  `json:"required_approvals"`
	RequireSignedCommits  bool `json:"require_signed_commits"`
}

// unsupportedBranchProtectionChecks lists the branch_protection.* policy
// checks Forgejo's branch protection API has no field for at all:
//
//   - require_code_owner_reviews: Forgejo's approvals_whitelist_teams/
//     usernames restricts WHO may approve to a fixed list, which is not
//     the same thing as GitHub's CODEOWNERS-file-driven requirement, and
//     there is no field distinguishing "requires an owner's approval"
//     from an ordinary required-approvals count.
//   - allow_force_pushes / allow_deletions: Forgejo has one combined
//     enable_push/push-whitelist control for direct pushes, not GitHub's
//     separate toggles for force-pushing vs. deleting a protected branch.
var unsupportedBranchProtectionChecks = []string{
	"require_code_owner_reviews",
	"allow_force_pushes",
	"allow_deletions",
}

// GetBranchProtection fetches the protection settings for owner/repo@branch.
//
// RequirePullRequest is approximated from enable_push==false (direct
// pushes disabled, so a change can only land via a pull request) --
// Forgejo has no separate "pull request required" toggle distinct from
// that. This is a semantic approximation, not an exact match to GitHub's
// field of the same policy name; see this package's doc comment.
func (c *Client) GetBranchProtection(ctx context.Context, owner, repo, branch string) (*scm.BranchProtection, error) {
	path := fmt.Sprintf("/repos/%s/%s/branch_protections/%s",
		url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(branch))
	var bp giteaBranchProtection
	resp, err := c.get(ctx, path, &bp)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return &scm.BranchProtection{Branch: branch, Protected: false}, nil
		}
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &scm.BranchProtection{Branch: branch, Unknown: true, UnknownReason: apiErrorMessage(err)}, nil
		}
		return nil, fmt.Errorf("get branch protection for %s/%s@%s: %w", owner, repo, branch, err)
	}

	return &scm.BranchProtection{
		Branch:                       branch,
		Protected:                    true,
		RequirePullRequest:           !bp.EnablePush,
		RequiredApprovingReviewCount: bp.RequiredApprovals,
		DismissStaleReviews:          bp.DismissStaleApprovals,
		EnforceAdmins:                bp.ApplyToAdmins,
		RequireSignedCommits:         bp.RequireSignedCommits,
		UnsupportedChecks:            unsupportedBranchProtectionChecks,
	}, nil
}
