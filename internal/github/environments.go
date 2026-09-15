package github

import (
	"context"
	"fmt"
	"net/http"

	gogithub "github.com/google/go-github/v90/github"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// ListEnvironments lists every environment in owner/repo, across all pages.
//
// RequireBranchPolicy is set from the environment's deployment_branch_policy
// object (protected_branches or custom_branch_policies); this collection
// layer does not resolve the *specific* branch names a custom policy
// allows -- that would need a second, per-environment API call
// (ListDeploymentBranchPolicies) this check doesn't make yet.
func (c *Client) ListEnvironments(ctx context.Context, owner, repo string) (*scm.EnvironmentList, error) {
	var all []scm.Environment
	opts := &gogithub.EnvironmentListOptions{ListOptions: gogithub.ListOptions{PerPage: 100}}
	for {
		envResp, resp, err := c.gh.Repositories.ListEnvironments(ctx, owner, repo, opts)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &scm.EnvironmentList{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
			}
			return nil, fmt.Errorf("list environments for %s/%s: %w", owner, repo, err)
		}
		for _, e := range envResp.Environments {
			reviewers := 0
			for _, rule := range e.GetProtectionRules() {
				if rule.GetType() == "required_reviewers" {
					reviewers = len(rule.GetReviewers())
				}
			}
			requireBranchPolicy := false
			if bp := e.GetDeploymentBranchPolicy(); bp != nil {
				requireBranchPolicy = bp.GetProtectedBranches() || bp.GetCustomBranchPolicies()
			}
			all = append(all, scm.Environment{
				Name:                  e.GetName(),
				RequiredReviewerCount: reviewers,
				RequireBranchPolicy:   requireBranchPolicy,
			})
		}
		if resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}
	return &scm.EnvironmentList{Environments: all}, nil
}
