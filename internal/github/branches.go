package github

import (
	"context"
	"fmt"
	"net/http"

	gogithub "github.com/google/go-github/v90/github"
)

// BranchList is the collection layer's view of a repository's branches.
//
// Unknown is true on a 403 (e.g. missing the "Contents" read permission) --
// see CLAUDE.md's "Auth" section. Without a branch list there is no way to
// know which branches match a policy's patterns, so callers should record
// this as a single repo-level "unknown" finding rather than aborting the
// whole run.
type BranchList struct {
	Names         []string
	Unknown       bool
	UnknownReason string
}

// ListBranches lists every branch name in owner/repo, across all pages.
func (c *Client) ListBranches(ctx context.Context, owner, repo string) (*BranchList, error) {
	var names []string
	opts := &gogithub.BranchListOptions{ListOptions: gogithub.ListOptions{PerPage: 100}}
	for {
		branches, resp, err := c.gh.Repositories.ListBranches(ctx, owner, repo, opts)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &BranchList{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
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
	return &BranchList{Names: names}, nil
}

// BranchProtection is the collection layer's view of one branch's
// protection settings.
//
// Unknown is true on a 403 -- see CLAUDE.md's "Auth" section. A 403 here is
// NOT always insufficient token scope: GitHub also returns 403 for branch
// protection on a private repo when the org/repo's plan doesn't include it
// (no token permission fixes that). UnknownReason carries GitHub's actual
// explanation so a Finding's detail reflects the real cause instead of
// guessing. A 404 (no protection configured on this branch) is a
// genuinely verified result and comes back as Protected=false, not
// Unknown: those two cases must not collapse together any more than
// "unknown" and "fail" may.
type BranchProtection struct {
	Branch                       string `json:"branch"`
	Protected                    bool   `json:"protected"`
	RequirePullRequest           bool   `json:"require_pull_request"`
	RequiredApprovingReviewCount int    `json:"required_approving_review_count"`
	DismissStaleReviews          bool   `json:"dismiss_stale_reviews"`
	RequireCodeOwnerReviews      bool   `json:"require_code_owner_reviews"`
	EnforceAdmins                bool   `json:"enforce_admins"`
	AllowForcePushes             bool   `json:"allow_force_pushes"`
	AllowDeletions               bool   `json:"allow_deletions"`
	RequireSignedCommits         bool   `json:"require_signed_commits"`
	Unknown                      bool   `json:"unknown"`
	UnknownReason                string `json:"unknown_reason,omitempty"`
}

// GetBranchProtection fetches the protection settings for owner/repo@branch.
func (c *Client) GetBranchProtection(ctx context.Context, owner, repo, branch string) (*BranchProtection, error) {
	p, resp, err := c.gh.Repositories.GetBranchProtection(ctx, owner, repo, branch)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &BranchProtection{Branch: branch, Unknown: true, UnknownReason: forbiddenReason(err)}, nil
		}
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return &BranchProtection{Branch: branch, Protected: false}, nil
		}
		return nil, fmt.Errorf("get branch protection for %s/%s@%s: %w", owner, repo, branch, err)
	}

	reviews := p.RequiredPullRequestReviews
	return &BranchProtection{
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
	}, nil
}
