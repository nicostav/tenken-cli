package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"git.disroot.org/nicostav/tenken-cli/internal/policy"
)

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

	if perms := r.Org.ActionsPermissions; perms != nil {
		printf("Actions permissions:\n")
		printf("  allowed_actions:      %s\n", settingValue(perms.AllowedActions, perms.Unknown, perms.UnknownReason))
		printf("  enabled_repositories: %s\n", settingValue(perms.EnabledRepositories, perms.Unknown, perms.UnknownReason))
		printf("\n")
	}

	if s := r.Org.Settings; s != nil {
		printf("Org settings:\n")
		printf("  default_repository_permission: %s\n", settingValue(s.DefaultRepositoryPermission, s.Unknown, s.UnknownReason))
		printf("  two_factor_requirement_enabled: %s\n", settingValue(fmt.Sprintf("%v", s.TwoFactorRequirementEnabled), s.Unknown, s.UnknownReason))
		printf("\n")
	}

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
		for _, f := range repo.Findings {
			check := f.Check
			if f.Target != "" {
				check = fmt.Sprintf("%s (%s)", check, f.Target)
			}
			printf("  %s %s\n", c.badge(f.Status), check)
			if f.Detail != "" {
				printf("            %s\n", f.Detail)
			}
		}
	}

	return err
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

func (c colorizer) bold(s string) string { return c.wrap("1", s) }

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
