package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/secrets"
)

// secretScanCheck is policy.EvaluateSecretScan's check name -- matched here
// to pull its fail Findings out of the flat per-repo list below and render
// them as a grouped-by-file detail block instead, since a raw one-line-per-
// match listing (mixed in among every other check) is exactly what's hard
// to scan visually in a repo with more than one or two findings.
const secretScanCheck = "secret_scanning.finding"

// PrintSummary writes a human-readable, optionally colored summary of r to
// w -- what was collected, and whether it passed policy. Intended for
// stderr, with Write's JSON going to stdout, so `tenken-cli ... >
// report.json` still captures a clean machine-readable file while the
// terminal shows the readable version.
func PrintSummary(w io.Writer, r Report, color bool) error {
	c := colorizer{enabled: color}

	var err error
	printf := func(format string, args ...any) {
		if err != nil {
			return
		}
		_, err = fmt.Fprintf(w, format, args...)
	}

	printf("%s %s\n", c.bold("tenken-cli audit:"), r.RunMetadata.Org)
	printf("policy: %s\n", r.RunMetadata.PolicyFile)
	printf("run at: %s\n\n", r.RunMetadata.Timestamp.Format(time.RFC3339))

	// Actions permissions and org settings raw values are deliberately not
	// printed here -- they're already represented in Findings below
	// (org_actions_permissions, org.default_repository_permission,
	// org.require_two_factor_authentication), and repeating them as a
	// separate block just duplicated the same information twice at the
	// top of every run.

	if oc := r.Org.OutsideCollaborators; oc != nil {
		printf("Outside collaborators: %s\n\n", settingValue(fmt.Sprintf("%d", oc.Count), oc.Unknown, oc.UnknownReason))
	}

	printf("Findings:\n")
	for _, f := range r.Org.Findings {
		printf("  %s %s\n", c.badge(f.Status), f.Check)
		if f.Detail != "" {
			printf("            %s\n", f.Detail)
		}
	}

	for _, repo := range r.Repos {
		printf("\n%s %s\n", c.bold("repo:"), repo.Name)

		var secretFails []*secrets.Finding
		for _, f := range repo.Findings {
			if f.Check == secretScanCheck && f.Status == policy.StatusFail && f.SecretScan != nil {
				secretFails = append(secretFails, f.SecretScan)
				continue
			}
			check := f.Check
			if f.Target != "" {
				check = fmt.Sprintf("%s (%s)", check, f.Target)
			}
			printf("  %s %s\n", c.badge(f.Status), check)
			if f.Detail != "" {
				printf("            %s\n", f.Detail)
			}
		}

		if len(secretFails) > 0 {
			printf("  %s %s -- %d finding(s):\n", c.badge(policy.StatusFail), secretScanCheck, len(secretFails))
			if err == nil {
				err = PrintSecretFindings(w, color, secretFails)
			}
		}
	}

	return err
}

// PrintSecretFindings writes a grouped-by-file, colorized-if-color detail
// view of findings -- one repo's non-ignored secret-scan matches -- to w.
// Exported so cmd/tenken-cli's immediate per-repo progress output (printed
// as each repo's scan finishes, before the run's overall summary exists)
// renders a leaked credential identically to how PrintSummary renders it
// here at the end of the run, instead of the two drifting into different
// formats.
func PrintSecretFindings(w io.Writer, color bool, findings []*secrets.Finding) error {
	c := colorizer{enabled: color}
	var err error
	printf := func(format string, args ...any) {
		if err != nil {
			return
		}
		_, err = fmt.Fprintf(w, format, args...)
	}
	printSecretFindings(printf, c, findings)
	return err
}

// printSecretFindings renders findings -- one repo's non-ignored secret
// scan matches -- grouped by file (sorted by file, then by line within a
// file) so someone reviewing a repo with several matches sees "this file
// has these problems" rather than a flat, unordered list. Each match gets
// its rule/description, its masked match text (see secrets.Finding's doc
// comment on why this is masked rather than either the full value or
// nothing), and direct GitHub links to the commit and to the file at that
// commit -- when available; see commitAndFileURLs in internal/secrets for
// when a link can't be built.
func printSecretFindings(printf func(format string, args ...any), c colorizer, findings []*secrets.Finding) {
	sorted := make([]*secrets.Finding, len(findings))
	copy(sorted, findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].File != sorted[j].File {
			return sorted[i].File < sorted[j].File
		}
		return sorted[i].StartLine < sorted[j].StartLine
	})

	currentFile := ""
	for _, f := range sorted {
		if f.File != currentFile {
			currentFile = f.File
			printf("      %s\n", c.underline(currentFile))
		}

		printf("        - %s %s\n", c.yellow("["+f.RuleID+"]"), f.Description)
		if f.Match != "" {
			printf("          %s %s\n", c.dim("match:"), c.red(f.Match))
		}

		commit := f.Commit
		if len(commit) > 12 {
			commit = commit[:12]
		}
		meta := commit
		if f.Author != "" {
			meta += " by " + f.Author
		}
		if f.Date != "" {
			meta += " on " + f.Date
		}
		printf("          %s %s\n", c.dim("commit:"), meta)

		if f.CommitURL != "" {
			printf("          %s %s\n", c.dim("  link:"), c.cyan(f.CommitURL))
		}
		if f.FileURL != "" {
			printf("          %s %s\n", c.dim("  file:"), c.cyan(f.FileURL))
		}
	}
}

func settingValue(v string, unknown bool, unknownReason string) string {
	if unknown {
		return fmt.Sprintf("(unknown -- %s)", unknownReason)
	}
	if v == "" {
		return "(empty)"
	}
	return v
}

// colorizer wraps text in ANSI SGR codes when enabled, or passes it through
// unchanged otherwise (e.g. when the summary isn't going to a terminal, or
// NO_COLOR is set -- see cmd/tenken-cli for that decision).
type colorizer struct {
	enabled bool
}

func (c colorizer) wrap(code, s string) string {
	if !c.enabled {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (c colorizer) bold(s string) string      { return c.wrap("1", s) }
func (c colorizer) dim(s string) string       { return c.wrap("2", s) }
func (c colorizer) underline(s string) string { return c.wrap("4", s) }
func (c colorizer) red(s string) string       { return c.wrap("31", s) }
func (c colorizer) yellow(s string) string    { return c.wrap("33", s) }
func (c colorizer) cyan(s string) string      { return c.wrap("36", s) }

// badgeWidth is len("[UNKNOWN]"), the longest badge -- padding goes after
// the closing bracket so it stays tight around the word, e.g. "[PASS]   "
// rather than "[PASS   ]".
const badgeWidth = 9

func (c colorizer) badge(status policy.Status) string {
	label := fmt.Sprintf("%-*s", badgeWidth, "["+strings.ToUpper(string(status))+"]")
	switch status {
	case policy.StatusPass:
		return c.wrap("32", label) // green
	case policy.StatusFail:
		return c.wrap("31", label) // red
	case policy.StatusUnknown:
		return c.wrap("33", label) // yellow
	default:
		return label
	}
}
