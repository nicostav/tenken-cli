package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"golang.org/x/sync/errgroup"

	"git.disroot.org/nicostav/tenken-cli/internal/clone"
	ghclient "git.disroot.org/nicostav/tenken-cli/internal/github"
	"git.disroot.org/nicostav/tenken-cli/internal/pipelines"
	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/report"
	"git.disroot.org/nicostav/tenken-cli/internal/secrets"
)

// defaultCloneScanTimeout bounds a single repo's clone plus whichever of
// the two clone-based scans (secret scanning, pipeline scanning) are in
// scope for it, when that scan's own *Policy.TimeoutSeconds is unset (0),
// so one unexpectedly large repo can't stall the whole audit.
const defaultCloneScanTimeout = 10 * time.Minute

// cloneScanTimeout returns how long the shared clone plus whichever scans
// are in scope for this repo may run before being abandoned. When both
// secret and pipeline scanning are in scope, this is the larger of their
// two effective timeouts (each falling back to defaultCloneScanTimeout
// when its own TimeoutSeconds is unset) -- a slower-but-explicitly-
// configured scan should never get cut short by the other scan's
// shorter, possibly just-defaulted, timeout.
func cloneScanTimeout(pol policy.Policy, needsSecrets, needsPipelines bool) time.Duration {
	effective := func(seconds int) time.Duration {
		if seconds > 0 {
			return time.Duration(seconds) * time.Second
		}
		return defaultCloneScanTimeout
	}

	timeout := defaultCloneScanTimeout
	if needsSecrets {
		timeout = effective(pol.SecretScanning.TimeoutSeconds)
	}
	if needsPipelines {
		if t := effective(pol.PipelineScanning.TimeoutSeconds); t > timeout {
			timeout = t
		}
	}
	return timeout
}

// cloneScanLabel names which clone-based scan(s) a repo's clone is for, in
// the progress line printed before cloning starts.
func cloneScanLabel(needsSecrets, needsPipelines bool) string {
	switch {
	case needsSecrets && needsPipelines:
		return "secret + pipeline scan"
	case needsSecrets:
		return "secret scan"
	default:
		return "pipeline scan"
	}
}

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

	needsSecrets := policy.ShouldScanRepo(repo.Name, pol)
	needsPipelines := policy.ShouldScanRepoForPipelines(repo.Name, pol)

	if needsSecrets || needsPipelines {
		// Cloning + scanning is by far the slowest step here -- everything
		// above is one or two fast API calls -- so it gets its own progress
		// line rather than silently running inside the generic
		// "[i/n] checking %s..." line above, which is otherwise the only
		// clue a large repo's scan hasn't just hung. One clone is shared
		// between both scans rather than cloning twice -- see
		// internal/clone's package doc comment.
		fmt.Fprintf(os.Stderr, "  cloning %s for %s (this can take a while)...\n", repo.Name, cloneScanLabel(needsSecrets, needsPipelines))

		timeout := cloneScanTimeout(pol, needsSecrets, needsPipelines)
		scanCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		dir := ws.CloneDir(repo.Name)
		defer func() { _ = ws.RemoveClone(repo.Name) }()

		// Depth is driven by whichever scan actually needs history --
		// betterleaks needs full history to find a secret that was
		// committed and later deleted; poutine only ever looks at the
		// clone's current state, so pipeline-scanning-only repos get a
		// fast shallow clone. See internal/clone's package doc comment.
		shallow := !needsSecrets || pol.SecretScanning.Shallow

		if cloneErr := clone.CloneRepo(scanCtx, ws, repo.CloneURL, token, dir, shallow); cloneErr != nil {
			unknownReason := fmt.Sprintf("clone failed: %s", cloneErr)
			if needsSecrets {
				result := &secrets.ScanResult{Unknown: true, UnknownReason: unknownReason}
				rr.SecretScan = result
				findings := policy.EvaluateSecretScan(result, pol)
				rr.Findings = append(rr.Findings, findings...)
				printSecretScanStatus(result, findings, color)
			}
			if needsPipelines {
				result := &pipelines.ScanResult{Unknown: true, UnknownReason: unknownReason}
				rr.PipelineScan = result
				findings := policy.EvaluatePipelineScan(result, pol)
				rr.Findings = append(rr.Findings, findings...)
				printPipelineScanStatus(result, findings, color)
			}
			return rr, nil
		}

		var secretResult *secrets.ScanResult
		var pipelineResult *pipelines.ScanResult

		g, gctx := errgroup.WithContext(scanCtx)
		if needsSecrets {
			g.Go(func() error {
				result, err := secrets.ScanRepo(gctx, dir, repo.CloneURL)
				if err != nil {
					return fmt.Errorf("secret scan for %s: %w", repo.Name, err)
				}
				secretResult = result
				return nil
			})
		}
		if needsPipelines {
			g.Go(func() error {
				result, err := pipelines.ScanRepo(gctx, dir)
				if err != nil {
					return fmt.Errorf("pipeline scan for %s: %w", repo.Name, err)
				}
				pipelineResult = result
				return nil
			})
		}
		if err := g.Wait(); err != nil {
			return report.RepoReport{}, err
		}

		if secretResult != nil {
			rr.SecretScan = secretResult
			findings := policy.EvaluateSecretScan(secretResult, pol)
			rr.Findings = append(rr.Findings, findings...)
			printSecretScanStatus(secretResult, findings, color)
		}
		if pipelineResult != nil {
			rr.PipelineScan = pipelineResult
			findings := policy.EvaluatePipelineScan(pipelineResult, pol)
			rr.Findings = append(rr.Findings, findings...)
			printPipelineScanStatus(pipelineResult, findings, color)
		}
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

// printPipelineScanStatus is printSecretScanStatus's counterpart for
// pipeline scanning -- see its doc comment for the shared rationale.
func printPipelineScanStatus(result *pipelines.ScanResult, scanFindings []policy.Finding, color bool) {
	if result.Unknown {
		fmt.Fprintf(os.Stderr, "  pipeline scan: unknown -- %s\n", result.UnknownReason)
		return
	}

	var fails []*pipelines.Finding
	for _, f := range scanFindings {
		if f.Status == policy.StatusFail && f.PipelineScan != nil {
			fails = append(fails, f.PipelineScan)
		}
	}

	if len(fails) == 0 {
		fmt.Fprintln(os.Stderr, "  pipeline scan: clean")
		return
	}

	fmt.Fprintf(os.Stderr, "  pipeline scan: %d finding(s)\n", len(fails))
	if err := report.PrintPipelineFindings(os.Stderr, color, fails); err != nil {
		fmt.Fprintln(os.Stderr, "  warning: could not print pipeline scan findings:", err)
	}
}
