// Command tenken-cli audits GitHub organization and repository settings
// relevant to CI/CD security reviews. This file only wires the collection,
// policy, and report layers together and handles CLI flags/auth prompt --
// see CLAUDE.md's "Architecture" section.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/term"

	"git.disroot.org/nicostav/tenken-cli/internal/clone"
	giteaclient "git.disroot.org/nicostav/tenken-cli/internal/gitea"
	ghclient "git.disroot.org/nicostav/tenken-cli/internal/github"
	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/report"
	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

func init() {
	// betterleaks and poutine both log through zerolog's global logger,
	// which defaults to printing debug/info JSON lines straight to
	// stderr -- neither library's own CLI-level log-level setup ever
	// runs here, since both are used as in-process libraries rather than
	// through their own command-line entrypoints. Disabling it keeps
	// this tool's own curated stderr progress output (see repos.go) as
	// the only thing printed during a scan.
	zerolog.SetGlobalLevel(zerolog.Disabled)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "tenken-cli:", err)
		os.Exit(1)
	}
}

func run() error {
	startedAt := time.Now().UTC()

	orgURLFlag := flag.String("org-url", "", "URL of the organization/owner to audit, e.g. https://github.com/my-org or https://git.example.com/my-org (required unless run with no args)")
	repoURLFlag := flag.String("repo-url", "", "URL of a single repository to audit, e.g. https://github.com/my-org/my-repo (mutually exclusive with --org-url)")
	providerFlag := flag.String("provider", "", "override provider inference from the target URL's host: github or gitea (Forgejo is covered by gitea)")
	policyFlag := flag.String("policy", "", "path to policy YAML file (required unless run with no args)")
	anonymousFlag := flag.Bool("anonymous", false, "run without a token against a public target; checks that require authentication are reported as unknown")
	flag.Parse()

	color := colorEnabled()
	if err := printBanner(os.Stderr, startedAt, color); err != nil {
		return fmt.Errorf("print banner: %w", err)
	}

	interactive := len(os.Args) == 1

	var orgURL, repoURL, policyPath string
	useToken := true
	var providerOverride scm.Provider
	var pol policy.Policy
	var err error
	if interactive {
		// No args at all: drop into the interactive menu instead of
		// requiring flags. This first covers just the target URL
		// (--org-url or --repo-url), --policy, and whether to authenticate;
		// secret_scanning/pipeline_scanning are asked about further down,
		// once a token and the org's live repo list are available -- see
		// runTargetAndPolicyMenu's doc comment for why.
		orgURL, repoURL, policyPath, useToken, pol, err = runTargetAndPolicyMenu()
		if err != nil {
			return err
		}

		// Fail fast on a missing git here, before prompting for a token,
		// using the policy file's on-disk secret/pipeline scanning
		// settings -- same rationale as the flag-driven path below. The
		// menu questions further down can still turn scanning on even if
		// the file has it off; in that rarer case a missing git only
		// surfaces once the workspace is actually created after those
		// questions, not here, which is an accepted trade for not
		// blocking a token prompt on what the file happened to say before
		// the operator has answered anything.
		if policy.SecretScanningEnabled(pol) || policy.PipelineScanningEnabled(pol) {
			if err := clone.CheckGitAvailable(); err != nil {
				return fmt.Errorf("secret_scanning or pipeline_scanning is enabled in policy but %w", err)
			}
		}
	} else {
		if (*orgURLFlag == "") == (*repoURLFlag == "") {
			flag.Usage()
			return fmt.Errorf("exactly one of --org-url and --repo-url is required")
		}
		if *policyFlag == "" {
			flag.Usage()
			return fmt.Errorf("--policy is required")
		}
		orgURL, repoURL, policyPath = *orgURLFlag, *repoURLFlag, *policyFlag

		switch scm.Provider(*providerFlag) {
		case "", scm.ProviderGitHub, scm.ProviderGitea:
			providerOverride = scm.Provider(*providerFlag)
		default:
			return fmt.Errorf("--provider must be %q or %q, got %q", scm.ProviderGitHub, scm.ProviderGitea, *providerFlag)
		}

		pol, err = policy.Load(policyPath)
		if err != nil {
			return fmt.Errorf("load policy: %w", err)
		}

		// Secret scanning and pipeline scanning both clone repos locally
		// (sharing one clone per repo -- see internal/clone's package doc
		// comment), so either one being enabled needs git on PATH -- check
		// before prompting for a token, so a missing git fails fast rather
		// than partway through the audit. See internal/secrets' and
		// internal/pipelines' package docs for why betterleaks and
		// poutine, respectively. The interactive path above does its own
		// version of this check, since pol isn't final yet at this point
		// when running interactively.
		if policy.SecretScanningEnabled(pol) || policy.PipelineScanningEnabled(pol) {
			if err := clone.CheckGitAvailable(); err != nil {
				return fmt.Errorf("secret_scanning or pipeline_scanning is enabled in policy but %w", err)
			}
		}
	}

	repoMode := repoURL != ""
	// In the interactive menu the operator explicitly chose whether to
	// authenticate; in flag mode --anonymous decides. Either way an
	// anonymous run uses no token at all (env var included).
	anonymous := *anonymousFlag || (interactive && !useToken)

	var provider scm.Provider
	var apiBaseURL, owner, repoName, targetURL string
	if repoMode {
		parsed, err := parseRepoURL(repoURL, providerOverride)
		if err != nil {
			return fmt.Errorf("invalid repo URL: %w", err)
		}
		provider, apiBaseURL, owner, repoName, targetURL = parsed.Provider, parsed.APIBaseURL, parsed.Owner, parsed.Repo, repoURL
	} else {
		parsed, err := parseOrgURL(orgURL, providerOverride)
		if err != nil {
			return fmt.Errorf("invalid org URL: %w", err)
		}
		provider, apiBaseURL, owner, targetURL = parsed.Provider, parsed.APIBaseURL, parsed.OrgName, orgURL
	}

	token, err := readToken(provider, anonymous)
	if err != nil {
		return err
	}

	// Cancelling ctx on SIGINT/SIGTERM (instead of a bespoke signal
	// handler) lets a Ctrl-C during a clone or scan unwind through the
	// same deferred ws.Close() as a normal exit, rather than leaving a
	// clone behind on the operator's disk.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var client scm.Client
	switch provider {
	case scm.ProviderGitHub:
		client, err = ghclient.NewClient(token)
	case scm.ProviderGitea:
		client, err = giteaclient.NewClient(apiBaseURL, token)
	default:
		return fmt.Errorf("unsupported provider %q (want %q or %q)", provider, scm.ProviderGitHub, scm.ProviderGitea)
	}
	if err != nil {
		return fmt.Errorf("build %s client: %w", provider, err)
	}

	// A host that isn't github.com is assumed to be Gitea/Forgejo -- see
	// parseOrgURL's doc comment on why that inference can be wrong (e.g.
	// GitHub Enterprise Server, which this tool doesn't support). Confirm
	// it here, before anything else touches the API, so a wrong guess
	// fails fast with a clear message instead of a confusing per-check
	// error deep into the audit.
	if v, ok := client.(scm.Validator); ok {
		if err := v.Validate(ctx); err != nil {
			return fmt.Errorf("could not confirm %s as the provider for %s: %w (pass --provider to override the inferred provider)", provider, targetURL, err)
		}
	}

	if anonymous {
		// Wrap the client so every check that needs authentication reports
		// Unknown instead of misreading anonymous 404s as verified
		// negatives -- see scm.Anonymous's doc comment. Publicly readable
		// checks (branches, CODEOWNERS, repo metadata, clones) pass
		// through and still run.
		client = scm.Anonymous(client)
		fmt.Fprintln(os.Stderr, "note: running anonymously (no token) -- checks that require authentication will be reported as unknown")
		if provider == scm.ProviderGitHub {
			fmt.Fprintln(os.Stderr, "note: GitHub's unauthenticated API rate limit is 60 requests per hour per IP")
		}
	} else if exp, checkable, err := client.TokenExpiration(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not check token expiration:", err)
	} else if !checkable {
		fmt.Fprintln(os.Stderr, "note: this provider does not expose token expiration via its API; verify it manually")
	} else if exp == "" {
		fmt.Fprintln(os.Stderr, "warning: token has no expiration set")
	}

	// The repo list is what the interactive secret/pipeline-scanning menus
	// below offer real, currently-existing repo names from, and what
	// collectRepoReports then reuses so the org isn't listed twice. In
	// single-repo mode the target is explicit instead: one GetRepo call.
	var active []scm.Repo
	if repoMode {
		fmt.Fprintln(os.Stderr, "fetching repo...")
		r, err := client.GetRepo(ctx, owner, repoName)
		if err != nil {
			return err
		}
		if r.Archived {
			fmt.Fprintln(os.Stderr, "note: this repo is archived; scanning it anyway")
		}
		active = []scm.Repo{*r}
	} else {
		active, err = listActiveRepos(ctx, client, owner)
		if err != nil {
			return err
		}
	}

	if interactive {
		names := make([]string, len(active))
		for i, repo := range active {
			names[i] = repo.Name
		}
		if err := runSecretScanningMenu(&pol, names); err != nil {
			return err
		}
		if err := runPipelineScanningMenu(&pol, names); err != nil {
			return err
		}
	}

	// Now that pol reflects the operator's final answers (interactive) or
	// is already final (flag-driven), set up the shared clone workspace if
	// either scan ended up enabled. The flag-driven path already checked
	// git availability above using this same, now-unchanged pol; the
	// interactive path's check above used the policy file's on-disk
	// defaults, so this re-checks in case the menu just turned scanning on
	// interactively -- see the comment above runTargetAndPolicyMenu's call.
	cloneBasedScanningEnabled := policy.SecretScanningEnabled(pol) || policy.PipelineScanningEnabled(pol)
	var ws *clone.Workspace
	if cloneBasedScanningEnabled {
		if err := clone.CheckGitAvailable(); err != nil {
			return fmt.Errorf("secret_scanning or pipeline_scanning is enabled in policy but %w", err)
		}
		clone.SweepStale()
		ws, err = clone.NewWorkspace()
		if err != nil {
			return fmt.Errorf("create scan workspace: %w", err)
		}
		defer func() {
			if err := ws.Close(); err != nil {
				fmt.Fprintln(os.Stderr, "warning: could not remove scan workspace:", err)
			}
		}()
	}

	// Org-level checks only exist for an org scan; a single-repo run has
	// no org, so the report's org section is omitted entirely (see
	// report.Report.Org) rather than filled with unknowns.
	var orgReport *report.OrgReport
	if !repoMode {
		o, err := collectOrgReport(ctx, client, owner, pol)
		if err != nil {
			return err
		}
		orgReport = &o
	}

	repoReports, err := collectRepoReports(ctx, client, owner, token, ws, pol, active, color)
	if err != nil {
		return err
	}

	rpt := report.Report{
		RunMetadata: report.RunMetadata{
			Timestamp:        startedAt,
			Target:           report.TargetOrg,
			Org:              owner,
			OrgURL:           targetURL,
			Provider:         provider,
			PolicyFile:       policyPath,
			Authenticated:    token != "",
			SecretScanning:   pol.SecretScanning,
			PipelineScanning: pol.PipelineScanning,
		},
		Org:   orgReport,
		Repos: repoReports,
	}
	if repoMode {
		rpt.RunMetadata.Target = report.TargetRepo
		rpt.RunMetadata.Repo = repoName
	}

	if err := report.PrintSummary(os.Stderr, rpt, color); err != nil {
		return fmt.Errorf("print summary: %w", err)
	}

	return promptSaveReport(rpt, startedAt)
}

// colorEnabled reports whether the terminal summary should use ANSI color:
// only when stderr is an actual terminal and NO_COLOR isn't set (see
// https://no-color.org). Piping/redirecting stderr, or setting NO_COLOR,
// gets plain text instead.
func colorEnabled() bool {
	return os.Getenv("NO_COLOR") == "" && term.IsTerminal(int(os.Stderr.Fd()))
}

// readToken returns provider's token env var if set (a fallback for
// future CI use), or otherwise prompts for a PAT via masked stdin -- the
// primary auth path. When anonymous is true, no token is used at all
// (the env var is skipped too) and "" is returned: the caller builds an
// unauthenticated client and wraps it in scm.Anonymous, which is only
// meaningful for public targets. The token is never written to disk,
// logged, or included in error messages. See CLAUDE.md's "Auth" section.
func readToken(provider scm.Provider, anonymous bool) (string, error) {
	envVar, prompt := "GITHUB_TOKEN", "GitHub token: "
	if provider == scm.ProviderGitea {
		envVar, prompt = "GITEA_TOKEN", "Gitea/Forgejo token: "
	}

	if anonymous {
		return "", nil
	}

	if tok := os.Getenv(envVar); tok != "" {
		return tok, nil
	}

	fmt.Fprint(os.Stderr, prompt)
	tokBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read token: %w", err)
	}

	tok := strings.TrimSpace(string(tokBytes))
	if tok == "" {
		return "", fmt.Errorf("no token provided")
	}
	return tok, nil
}
