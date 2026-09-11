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
	ghclient "git.disroot.org/nicostav/tenken-cli/internal/github"
	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/report"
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

	orgFlag := flag.String("org", "", "GitHub organization to audit (required unless run with no args)")
	policyFlag := flag.String("policy", "", "path to policy YAML file (required unless run with no args)")
	flag.Parse()

	color := colorEnabled()
	if err := printBanner(os.Stderr, startedAt, color); err != nil {
		return fmt.Errorf("print banner: %w", err)
	}

	interactive := len(os.Args) == 1

	var org, policyPath string
	var pol policy.Policy
	var err error
	if interactive {
		// No args at all: drop into the interactive menu instead of
		// requiring flags. This first covers just --org/--policy;
		// secret_scanning/pipeline_scanning are asked about further down,
		// once a token and the org's live repo list are available -- see
		// runOrgAndPolicyMenu's doc comment for why.
		org, policyPath, pol, err = runOrgAndPolicyMenu()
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
		if *orgFlag == "" || *policyFlag == "" {
			flag.Usage()
			return fmt.Errorf("--org and --policy are required")
		}
		org, policyPath = *orgFlag, *policyFlag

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

	token, err := readToken()
	if err != nil {
		return err
	}

	client, err := ghclient.NewClient(token)
	if err != nil {
		return fmt.Errorf("build github client: %w", err)
	}

	// Cancelling ctx on SIGINT/SIGTERM (instead of a bespoke signal
	// handler) lets a Ctrl-C during a clone or scan unwind through the
	// same deferred ws.Close() as a normal exit, rather than leaving a
	// clone behind on the operator's disk.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if exp, err := client.TokenExpiration(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not check token expiration:", err)
	} else if exp == "" {
		fmt.Fprintln(os.Stderr, "warning: token has no expiration set")
	}

	// Listed once, up front, right after the client is ready: this is what
	// lets the interactive secret/pipeline-scanning menus below offer
	// real, currently-existing repo names for their "which repos" question
	// instead of requiring them typed from memory, and the same list is
	// then reused by collectRepoReports so the org isn't listed twice.
	active, err := listActiveRepos(ctx, client, org)
	if err != nil {
		return err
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
	// interactively -- see the comment above runOrgAndPolicyMenu's call.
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

	orgReport, err := collectOrgReport(ctx, client, org, pol)
	if err != nil {
		return err
	}

	repoReports, err := collectRepoReports(ctx, client, org, token, ws, pol, active, color)
	if err != nil {
		return err
	}

	rpt := report.Report{
		RunMetadata: report.RunMetadata{
			Timestamp:        startedAt,
			Org:              org,
			PolicyFile:       policyPath,
			SecretScanning:   pol.SecretScanning,
			PipelineScanning: pol.PipelineScanning,
		},
		Org:   orgReport,
		Repos: repoReports,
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

// readToken returns GITHUB_TOKEN if set (a fallback for future CI use), or
// otherwise prompts for a PAT via masked stdin -- the primary auth path.
// The token is never written to disk, logged, or included in error
// messages. See CLAUDE.md's "Auth" section.
func readToken() (string, error) {
	if tok := os.Getenv("GITHUB_TOKEN"); tok != "" {
		return tok, nil
	}

	fmt.Fprint(os.Stderr, "GitHub token: ")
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
