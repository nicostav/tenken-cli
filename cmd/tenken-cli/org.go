package main

import (
	"context"
	"fmt"
	"os"

	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/report"
	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// collectOrgReport runs every org-level check against org and evaluates
// the results against pol. This is wiring only -- see CLAUDE.md's
// "Architecture" section -- the actual API calls live in the scm.Client
// implementation and the actual pass/fail logic lives in policy.
func collectOrgReport(ctx context.Context, client scm.Client, org string, pol policy.Policy) (report.OrgReport, error) {
	fmt.Fprintln(os.Stderr, "checking org-level settings...")

	perms, err := client.GetOrgActionsPermissions(ctx, org)
	if err != nil {
		return report.OrgReport{}, fmt.Errorf("collect org actions permissions: %w", err)
	}

	settings, err := client.GetOrgSettings(ctx, org)
	if err != nil {
		return report.OrgReport{}, fmt.Errorf("collect org settings: %w", err)
	}

	outsideCollaborators, err := client.ListOutsideCollaborators(ctx, org)
	if err != nil {
		return report.OrgReport{}, fmt.Errorf("collect outside collaborators: %w", err)
	}

	runners, err := client.ListOrganizationRunners(ctx, org)
	if err != nil {
		return report.OrgReport{}, fmt.Errorf("collect organization runners: %w", err)
	}

	var findings []policy.Finding
	findings = append(findings, policy.EvaluateOrgActionsPermissions(perms, pol))
	findings = append(findings, policy.EvaluateOrgSettings(settings, pol)...)
	findings = append(findings, policy.EvaluateOutsideCollaborators(outsideCollaborators, pol)...)
	findings = append(findings, policy.EvaluateRunners(runners, pol)...)

	return report.OrgReport{
		ActionsPermissions:   perms,
		Settings:             settings,
		OutsideCollaborators: outsideCollaborators,
		Runners:              runners,
		Findings:             findings,
	}, nil
}
