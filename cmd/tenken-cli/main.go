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
	"strings"
	"time"

	"golang.org/x/term"

	ghclient "git.disroot.org/nicostav/tenken-cli/internal/github"
	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/report"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "tenken-cli:", err)
		os.Exit(1)
	}
}

func run() error {
	orgFlag := flag.String("org", "", "GitHub organization to audit (required unless run with no args)")
	policyFlag := flag.String("policy", "", "path to policy YAML file (required unless run with no args)")
	flag.Parse()

	var org, policyPath string
	if len(os.Args) == 1 {
		// No args at all: drop into the interactive menu instead of
		// requiring flags.
		var err error
		org, policyPath, err = runMenu()
		if err != nil {
			return err
		}
	} else {
		if *orgFlag == "" || *policyFlag == "" {
			flag.Usage()
			return fmt.Errorf("--org and --policy are required")
		}
		org, policyPath = *orgFlag, *policyFlag
	}

	pol, err := policy.Load(policyPath)
	if err != nil {
		return fmt.Errorf("load policy: %w", err)
	}

	token, err := readToken()
	if err != nil {
		return err
	}

	client, err := ghclient.NewClient(token)
	if err != nil {
		return fmt.Errorf("build github client: %w", err)
	}

	ctx := context.Background()

	if exp, err := client.TokenExpiration(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not check token expiration:", err)
	} else if exp == "" {
		fmt.Fprintln(os.Stderr, "warning: token has no expiration set")
	}

	perms, err := client.GetOrgActionsPermissions(ctx, org)
	if err != nil {
		return fmt.Errorf("collect org actions permissions: %w", err)
	}

	finding := policy.EvaluateOrgActionsPermissions(perms, pol)

	repoReports, err := collectRepoReports(ctx, client, org, pol)
	if err != nil {
		return err
	}

	rpt := report.Report{
		RunMetadata: report.RunMetadata{
			Timestamp:  time.Now().UTC(),
			Org:        org,
			PolicyFile: policyPath,
		},
		Org: report.OrgReport{
			ActionsPermissions: perms,
			Findings:           []policy.Finding{finding},
		},
		Repos: repoReports,
	}

	if err := report.PrintSummary(os.Stderr, rpt, colorEnabled()); err != nil {
		return fmt.Errorf("print summary: %w", err)
	}

	return report.Write(os.Stdout, rpt)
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
