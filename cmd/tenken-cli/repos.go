package main

import (
	"context"
	"fmt"

	ghclient "git.disroot.org/nicostav/tenken-cli/internal/github"
	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/report"
)

// collectRepoReports runs every per-repo check (currently: branch
// protection) against each non-archived repo in org and evaluates the
// results against pol. This is wiring only -- see CLAUDE.md's
// "Architecture" section -- the actual API calls live in ghclient and the
// actual pass/fail logic lives in policy.
func collectRepoReports(ctx context.Context, client *ghclient.Client, org string, pol policy.Policy) ([]report.RepoReport, error) {
	repos, err := client.ListRepos(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("list repos: %w", err)
	}

	var reports []report.RepoReport
	for _, repo := range repos {
		if repo.Archived {
			continue
		}

		branchList, err := client.ListBranches(ctx, org, repo.Name)
		if err != nil {
			return nil, fmt.Errorf("list branches for %s: %w", repo.Name, err)
		}

		rr := report.RepoReport{Name: repo.Name}
		if branchList.Unknown {
			rr.Findings = append(rr.Findings, policy.Finding{
				Check:  "branch_protection",
				Status: policy.StatusUnknown,
				Detail: fmt.Sprintf("could not list branches: %s", branchList.UnknownReason),
			})
			reports = append(reports, rr)
			continue
		}

		for _, branch := range policy.SelectBranches(branchList.Names, pol) {
			bp, err := client.GetBranchProtection(ctx, org, repo.Name, branch)
			if err != nil {
				return nil, fmt.Errorf("get branch protection for %s@%s: %w", repo.Name, branch, err)
			}
			rr.BranchProtection = append(rr.BranchProtection, *bp)
			rr.Findings = append(rr.Findings, policy.EvaluateBranchProtection(bp, pol)...)
		}
		reports = append(reports, rr)
	}
	return reports, nil
}
