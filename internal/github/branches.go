package github

import (
	"context"
	"fmt"
	"net/http"

	gogithub "github.com/google/go-github/v90/github"

	"github.com/nicostav/tenken-cli/internal/scm"
)

// ListBranches lists every branch name in owner/repo, across all pages.
func (c *Client) ListBranches(ctx context.Context, owner, repo string) (*scm.BranchList, error) {
	var names []string
	opts := &gogithub.BranchListOptions{ListOptions: gogithub.ListOptions{PerPage: 100}}
	for {
		branches, resp, err := c.gh.Repositories.ListBranches(ctx, owner, repo, opts)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &scm.BranchList{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
			}
			return nil, fmt.Errorf("list branches for %s/%s: %w", owner, repo, err)
		}
		for _, b := range branches {
			names = append(names, b.GetName())
		}
		if resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}
	return &scm.BranchList{Names: names}, nil
}

// GetBranchProtection fetches the effective protection settings for
// owner/repo@branch: classic branch protection merged with any repository
// rulesets (repo- or org-level) that target the branch. Each field takes
// the strictest value across the two, because both apply together. A
// branch with neither is Protected=false.
func (c *Client) GetBranchProtection(ctx context.Context, owner, repo, branch string) (*scm.BranchProtection, error) {
	p, resp, err := c.gh.Repositories.GetBranchProtection(ctx, owner, repo, branch)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &scm.BranchProtection{Branch: branch, Unknown: true, UnknownReason: forbiddenReason(err)}, nil
		}
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			// No classic rule; a ruleset may still protect the branch.
			return c.mergeRulesets(ctx, owner, repo, &scm.BranchProtection{Branch: branch}, false)
		}
		return nil, fmt.Errorf("get branch protection for %s/%s@%s: %w", owner, repo, branch, err)
	}

	reviews := p.RequiredPullRequestReviews
	bp := &scm.BranchProtection{
		Branch:                       branch,
		Protected:                    true,
		RequirePullRequest:           reviews != nil,
		RequiredApprovingReviewCount: reviews.GetRequiredApprovingReviewCount(),
		DismissStaleReviews:          reviews.GetDismissStaleReviews(),
		RequireCodeOwnerReviews:      reviews.GetRequireCodeOwnerReviews(),
		EnforceAdmins:                p.GetEnforceAdmins().GetEnabled(),
		AllowForcePushes:             p.GetAllowForcePushes().GetEnabled(),
		AllowDeletions:               p.GetAllowDeletions().GetEnabled(),
		RequireSignedCommits:         p.GetRequiredSignatures().GetEnabled(),
	}
	return c.mergeRulesets(ctx, owner, repo, bp, true)
}
