package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"git.disroot.org/nicostav/tenken-cli/internal/clone"
	ghclient "git.disroot.org/nicostav/tenken-cli/internal/github"
	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/report"
	"git.disroot.org/nicostav/tenken-cli/internal/secrets"
)

// defaultSecretScanTimeout bounds a single repo's clone+scan when
// policy.SecretScanningPolicy.TimeoutSeconds is unset (0), so one
// unexpectedly large repo can't stall the whole audit.
const defaultSecretScanTimeout = 10 * time.Minute

// listActiveRepos lists every non-archived repository in org. Called once,
// up front -- before any secret-scanning repo picker and before the
// per-repo audit loop -- so the same list backs both the interactive
// "which repos should be scanned for secrets" picker in menu.go and
// collectRepoReports below, instead of listing the org twice.
func listActiveRepos(ctx context.Context, client *ghclient.Client, org string) ([]ghclient.Repo, error) {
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
	return active, nil
}

// collectRepoReports runs every per-repo check against each repo in active
// and evaluates the results against pol. This is wiring only -- see
// CLAUDE.md's "Architecture" section -- the actual API calls live in
// ghclient and the actual pass/fail logic lives in policy. active is
// expected to already be filtered to non-archived repos -- see
// listActiveRepos, called once in main.go before this.
//
// Each repo does several sequential API calls (branches, protection,
// codeowners, workflow permissions, environments, secrets), which can take
// a while on a large org -- a progress line per repo on stderr is the only
// signal the run hasn't hung, since nothing else prints until the whole
// audit finishes.
func collectRepoReports(ctx context.Context, client *ghclient.Client, org, token string, ws *clone.Workspace, pol policy.Policy, active []ghclient.Repo, color bool) ([]report.RepoReport, error) {
	reports := make([]report.RepoReport, 0, len(active))
	for i, repo := range active {
		fmt.Fprintf(os.Stderr, "[%d/%d] checking %s...\n", i+1, len(active), repo.Name)

		rr, err := collectRepoReport(ctx, client, org, repo, token, ws, pol, color)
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
func collectRepoReport(ctx context.Context, client *ghclient.Client, org string, repo ghclient.Repo, token string, ws *clone.Workspace, pol policy.Policy, color bool) (report.RepoReport, error) {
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

	if policy.ShouldScanRepo(repo.Name, pol) {
		// Cloning + a full-history scan is by far the slowest step here --
		// everything above is one or two fast API calls -- so it gets its
		// own progress line rather than silently running inside the
		// generic "[i/n] checking %s..." line above, which is otherwise
		// the only clue a large repo's scan hasn't just hung.
		fmt.Fprintf(os.Stderr, "  scanning %s for secrets (cloning + full history, this can take a while)...\n", repo.Name)

		timeout := defaultSecretScanTimeout
		if pol.SecretScanning.TimeoutSeconds > 0 {
			timeout = time.Duration(pol.SecretScanning.TimeoutSeconds) * time.Second
		}
		scanCtx, cancel := context.WithTimeout(ctx, timeout)
		scanResult, err := secrets.ScanRepo(scanCtx, ws, repo.Name, repo.CloneURL, token, pol.SecretScanning.Shallow)
		cancel()
		if err != nil {
			return report.RepoReport{}, fmt.Errorf("secret scan for %s: %w", repo.Name, err)
		}
		rr.SecretScan = scanResult

		scanFindings := policy.EvaluateSecretScan(scanResult, pol)
		rr.Findings = append(rr.Findings, scanFindings...)
		printSecretScanStatus(scanResult, scanFindings, color)
	}

	return rr, nil
}

// printSecretScanStatus prints an immediate, per-repo result line to
// stderr right after a scan finishes -- unknown/clean/grouped-by-file
// detail on any findings -- so a security-relevant result is visible as
// it's discovered rather than only surfacing at the very end in the full
// JSON report or the final colored summary. Derived from scanFindings
// (policy.EvaluateSecretScan's output), not the raw scanResult, so what's
// shown here always matches what the final summary reports -- a finding on
// an ignore_rules-listed rule ID is filtered out of both the same way. The
// detail rendering itself is report.PrintSecretFindings -- the same
// function PrintSummary uses -- so a leaked credential looks identical
// whichever of the two this run surfaces it through first.
func printSecretScanStatus(result *secrets.ScanResult, scanFindings []policy.Finding, color bool) {
	if result.Unknown {
		fmt.Fprintf(os.Stderr, "  secret scan: unknown -- %s\n", result.UnknownReason)
		return
	}

	var fails []*secrets.Finding
	for _, f := range scanFindings {
		if f.Status == policy.StatusFail && f.SecretScan != nil {
			fails = append(fails, f.SecretScan)
		}
	}

	if len(fails) == 0 {
		fmt.Fprintln(os.Stderr, "  secret scan: clean")
		return
	}

	fmt.Fprintf(os.Stderr, "  secret scan: %d finding(s)\n", len(fails))
	if err := report.PrintSecretFindings(os.Stderr, color, fails); err != nil {
		fmt.Fprintln(os.Stderr, "  warning: could not print secret scan findings:", err)
	}
}
