package policy

import (
	"testing"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

func TestEvaluateEnvironments(t *testing.T) {
	pol := Policy{Environments: EnvironmentsPolicy{
		ProductionNames:               []string{"production"},
		RequireReviewers:              true,
		MinReviewers:                  2,
		RequireDeploymentBranchPolicy: true,
	}}

	t.Run("non-production environments are ignored", func(t *testing.T) {
		collected := &scm.EnvironmentList{Environments: []scm.Environment{
			{Name: "staging", RequiredReviewerCount: 0, RequireBranchPolicy: false},
		}}
		findings := EvaluateEnvironments(collected, pol)
		if len(findings) != 0 {
			t.Fatalf("got %+v, want no findings for a non-production environment", findings)
		}
	})

	t.Run("compliant production environment passes", func(t *testing.T) {
		collected := &scm.EnvironmentList{Environments: []scm.Environment{
			{Name: "production", RequiredReviewerCount: 2, RequireBranchPolicy: true},
		}}
		findings := EvaluateEnvironments(collected, pol)
		if len(findings) != 2 {
			t.Fatalf("got %d findings, want 2", len(findings))
		}
		for _, f := range findings {
			if f.Status != StatusPass {
				t.Errorf("check %s: status = %q, want pass", f.Check, f.Status)
			}
			if f.Target != "production" {
				t.Errorf("check %s: target = %q, want %q", f.Check, f.Target, "production")
			}
		}
	})

	t.Run("reviewer count below minimum fails only that check", func(t *testing.T) {
		collected := &scm.EnvironmentList{Environments: []scm.Environment{
			{Name: "production", RequiredReviewerCount: 1, RequireBranchPolicy: true},
		}}
		findings := EvaluateEnvironments(collected, pol)
		for _, f := range findings {
			switch f.Check {
			case "environments.require_reviewers":
				if f.Status != StatusFail {
					t.Errorf("status = %q, want fail", f.Status)
				}
			case "environments.require_deployment_branch_policy":
				if f.Status != StatusPass {
					t.Errorf("status = %q, want pass", f.Status)
				}
			}
		}
	})

	t.Run("403 is reported unknown, never coerced to pass or fail", func(t *testing.T) {
		findings := EvaluateEnvironments(&scm.EnvironmentList{Unknown: true}, pol)
		if len(findings) != 1 || findings[0].Status != StatusUnknown {
			t.Fatalf("got %+v, want a single StatusUnknown finding", findings)
		}
	})

	t.Run("not applicable on a provider with no environments concept is never coerced to unknown or pass/fail", func(t *testing.T) {
		findings := EvaluateEnvironments(&scm.EnvironmentList{NotApplicable: true, NotApplicableReason: "no such concept"}, pol)
		if len(findings) != 1 || findings[0].Status != StatusNotApplicable {
			t.Fatalf("got %+v, want a single StatusNotApplicable finding", findings)
		}
	})
}
