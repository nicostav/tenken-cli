package main

import (
	"context"
	"fmt"
	"os"

	ghclient "git.disroot.org/nicostav/tenken-cli/internal/github"
	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/report"
)

// collectRepoReports runs every per-repo check against each non-archived
// repo in org and evaluates the results against pol. This is wiring only
// -- see CLAUDE.md's "Architecture" section -- the actual API calls live
// in ghclient and the actual pass/fail logic lives in policy.
//
// Each repo does several sequential API calls (branches, protection,
// codeowners, workflow permissions, environments, secrets), which can take
// a while on a large org -- a progress line per repo on stderr is the only
// signal the run hasn't hung, since nothing else prints until the whole
// audit finishes.
func collectRepoReports(ctx context.Context, client *ghclient.Client, org string, pol policy.Policy) ([]report.RepoReport, error) {
	fmt.Fprintln(os.Stderr, "listing repos...")

	all, err := client.ListRepos(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("list repos: %w", err)
	}

	active := make([]ghclient.Repo, 0, len(all))
	for _, repo := range all {
		if !repo.Archived {
			active = append(active, repo)
		}
	}

	reports := make([]report.RepoReport, 0, len(active))
	for i, repo := range active {
		fmt.Fprintf(os.Stderr, "[%d/%d] checking %s...\n", i+1, len(active), repo.Name)

		rr, err := collectRepoReport(ctx, client, org, repo, pol)
		if err != nil {
			return nil, err
		}
		reports = append(reports, rr)
	}
	return reports, nil
}

// collectRepoReport runs every per-repo check against one repo. Each
// check's own 403 handling degrades that check to an "unknown" finding
// rather than aborting -- see CLAUDE.md's "Auth" section -- so a scope gap
// on one check (e.g. missing Contents:Read for branch listing) doesn't
// prevent the rest of this repo's checks from running.
func collectRepoReport(ctx context.Context, client *ghclient.Client, org string, repo ghclient.Repo, pol policy.Policy) (report.RepoReport, error) {
	rr := report.RepoReport{Name: repo.Name, Settings: repo}

	branchList, err := client.ListBranches(ctx, org, repo.Name)
	if err != nil {
		return report.RepoReport{}, fmt.Errorf("list branches for %s: %w", repo.Name, err)
	}
	if branchList.Unknown {
		rr.Findings = append(rr.Findings, policy.Finding{
			Check:  "branch_protection",
			Status: policy.StatusUnknown,
			Detail: fmt.Sprintf("could not list branches: %s", branchList.UnknownReason),
		})
	} else {
		for _, branch := range policy.SelectBranches(branchList.Names, pol) {
			bp, err := client.GetBranchProtection(ctx, org, repo.Name, branch)
			if err != nil {
				return report.RepoReport{}, fmt.Errorf("get branch protection for %s@%s: %w", repo.Name, branch, err)
			}
			rr.BranchProtection = append(rr.BranchProtection, *bp)
			rr.Findings = append(rr.Findings, policy.EvaluateBranchProtection(bp, pol)...)
		}
	}

	codeowners, err := client.HasCodeownersFile(ctx, org, repo.Name)
	if err != nil {
		return report.RepoReport{}, fmt.Errorf("check codeowners for %s: %w", repo.Name, err)
	}
	rr.Codeowners = codeowners
	rr.Findings = append(rr.Findings, policy.EvaluateRepoSettings(repo, codeowners, pol)...)

	workflowPerms, err := client.GetDefaultWorkflowPermissions(ctx, org, repo.Name)
	if err != nil {
		return report.RepoReport{}, fmt.Errorf("get default workflow permissions for %s: %w", repo.Name, err)
	}
	rr.WorkflowPermissions = workflowPerms
	rr.Findings = append(rr.Findings, policy.EvaluateWorkflowPermissions(workflowPerms, pol))

	rr.Findings = append(rr.Findings, policy.EvaluateSecurityFeatures(repo, pol)...)

	environments, err := client.ListEnvironments(ctx, org, repo.Name)
	if err != nil {
		return report.RepoReport{}, fmt.Errorf("list environments for %s: %w", repo.Name, err)
	}
	rr.Environments = environments
	rr.Findings = append(rr.Findings, policy.EvaluateEnvironments(environments, pol)...)

	secretNames, err := client.ListRepoSecretAndVariableNames(ctx, org, repo.Name)
	if err != nil {
		return report.RepoReport{}, fmt.Errorf("list secret/variable names for %s: %w", repo.Name, err)
	}
	rr.SecretNames = secretNames
	rr.Findings = append(rr.Findings, policy.EvaluateSecretNames(secretNames, pol)...)

	return rr, nil
}
