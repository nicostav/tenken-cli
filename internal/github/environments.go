package github

import (
	"context"
	"fmt"
	"net/http"

	gogithub "github.com/google/go-github/v90/github"
)

// Environment is the collection layer's view of one repository environment.
//
// RequiredReviewerCount only reflects environments where GitHub returned a
// "required_reviewers" protection rule -- it does not distinguish "0
// reviewers configured" from "no such rule exists", since GitHub's
// response doesn't make that distinction either.
//
// RequireBranchPolicy is set from the environment's deployment_branch_policy
// object (protected_branches or custom_branch_policies); this collection
// layer does not resolve the *specific* branch names a custom policy
// allows -- that would need a second, per-environment API call
// (ListDeploymentBranchPolicies) this check doesn't make yet.
type Environment struct {
	Name                  string
	RequiredReviewerCount int
	RequireBranchPolicy   bool
}

// EnvironmentList is the collection layer's view of a repository's
// environments. Unknown is true only on a 403 -- see CLAUDE.md's "Auth"
// section.
type EnvironmentList struct {
	Environments  []Environment
	Unknown       bool
	UnknownReason string
}

// ListEnvironments lists every environment in owner/repo, across all pages.
func (c *Client) ListEnvironments(ctx context.Context, owner, repo string) (*EnvironmentList, error) {
	var all []Environment
	opts := &gogithub.EnvironmentListOptions{ListOptions: gogithub.ListOptions{PerPage: 100}}
	for {
		envResp, resp, err := c.gh.Repositories.ListEnvironments(ctx, owner, repo, opts)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &EnvironmentList{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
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
			all = append(all, Environment{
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
	return &EnvironmentList{Environments: all}, nil
}
