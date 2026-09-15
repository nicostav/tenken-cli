package policy

import (
	"testing"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

func TestSelectBranches(t *testing.T) {
	tests := []struct {
		name     string
		branches []string
		patterns []string
		want     []string
	}{
		{
			name:     "exact and glob match",
			branches: []string{"main", "develop", "release/1.0", "release/2.0", "feature/x"},
			patterns: []string{"main", "release/*"},
			want:     []string{"main", "release/1.0", "release/2.0"},
		},
		{
			name:     "no patterns match",
			branches: []string{"develop", "feature/x"},
			patterns: []string{"main", "release/*"},
			want:     nil,
		},
		{
			name:     "glob does not cross path segments",
			branches: []string{"release/1.0/hotfix"},
			patterns: []string{"release/*"},
			want:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SelectBranches(tt.branches, Policy{BranchProtection: BranchProtectionPolicy{Patterns: tt.patterns}})
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("got %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestEvaluateBranchProtection(t *testing.T) {
	fullPolicy := Policy{BranchProtection: BranchProtectionPolicy{
		Required:                     true,
		RequirePullRequest:           true,
		RequiredApprovingReviewCount: 1,
		DismissStaleReviews:          true,
		RequireCodeOwnerReviews:      true,
		EnforceAdmins:                true,
		AllowForcePushes:             false,
		AllowDeletions:               false,
		RequireSignedCommits:         true,
	}}

	compliant := &scm.BranchProtection{
		Branch:                       "main",
		Protected:                    true,
		RequirePullRequest:           true,
		RequiredApprovingReviewCount: 2, // exceeds the required minimum of 1
		DismissStaleReviews:          true,
		RequireCodeOwnerReviews:      true,
		EnforceAdmins:                true,
		AllowForcePushes:             false,
		AllowDeletions:               false,
		RequireSignedCommits:         true,
	}

	t.Run("fully compliant branch has no failing findings", func(t *testing.T) {
		findings := EvaluateBranchProtection(compliant, fullPolicy)
		for _, f := range findings {
			if f.Status != StatusPass {
				t.Errorf("check %s: status = %q, want pass (detail: %q)", f.Check, f.Status, f.Detail)
			}
			if f.Target != "main" {
				t.Errorf("check %s: branch = %q, want %q", f.Check, f.Target, "main")
			}
		}
	})

	t.Run("403 is reported unknown, never coerced to pass or fail", func(t *testing.T) {
		findings := EvaluateBranchProtection(&scm.BranchProtection{Branch: "main", Unknown: true}, fullPolicy)
		if len(findings) != 1 || findings[0].Status != StatusUnknown {
			t.Fatalf("got %+v, want a single StatusUnknown finding", findings)
		}
	})

	t.Run("unprotected branch only fails the required check, not the settings below it", func(t *testing.T) {
		findings := EvaluateBranchProtection(&scm.BranchProtection{Branch: "main", Protected: false}, fullPolicy)
		if len(findings) != 1 {
			t.Fatalf("got %d findings, want exactly 1 (branch_protection.required): %+v", len(findings), findings)
		}
		if findings[0].Check != "branch_protection.required" || findings[0].Status != StatusFail {
			t.Fatalf("got %+v, want a single failing branch_protection.required finding", findings[0])
		}
	})

	t.Run("force push allowed against a policy that disallows it fails only that check", func(t *testing.T) {
		nonCompliant := *compliant
		nonCompliant.AllowForcePushes = true
		findings := EvaluateBranchProtection(&nonCompliant, fullPolicy)

		var failing []Finding
		for _, f := range findings {
			if f.Status == StatusFail {
				failing = append(failing, f)
			}
		}
		if len(failing) != 1 || failing[0].Check != "branch_protection.allow_force_pushes" {
			t.Fatalf("got failing findings %+v, want exactly one for branch_protection.allow_force_pushes", failing)
		}
	})

	t.Run("review count below policy minimum fails", func(t *testing.T) {
		nonCompliant := *compliant
		nonCompliant.RequiredApprovingReviewCount = 0
		findings := EvaluateBranchProtection(&nonCompliant, fullPolicy)

		found := false
		for _, f := range findings {
			if f.Check == "branch_protection.required_approving_review_count" {
				found = true
				if f.Status != StatusFail {
					t.Errorf("status = %q, want fail", f.Status)
				}
			}
		}
		if !found {
			t.Fatal("expected a branch_protection.required_approving_review_count finding")
		}
	})

	t.Run("pull request review sub-checks are skipped when require_pull_request policy is false", func(t *testing.T) {
		p := fullPolicy
		p.BranchProtection.RequirePullRequest = false

		unreviewed := *compliant
		unreviewed.RequirePullRequest = false
		unreviewed.RequiredApprovingReviewCount = 0
		unreviewed.DismissStaleReviews = false
		unreviewed.RequireCodeOwnerReviews = false

		findings := EvaluateBranchProtection(&unreviewed, p)
		for _, f := range findings {
			switch f.Check {
			case "branch_protection.required_approving_review_count",
				"branch_protection.dismiss_stale_reviews",
				"branch_protection.require_code_owner_reviews":
				t.Errorf("did not expect check %s to be evaluated when require_pull_request policy is false", f.Check)
			}
		}
	})

	t.Run("checks the provider's API has no field for are reported not applicable, never coerced to pass or fail", func(t *testing.T) {
		limited := *compliant
		limited.UnsupportedChecks = []string{"allow_force_pushes", "allow_deletions"}
		findings := EvaluateBranchProtection(&limited, fullPolicy)

		checked := map[string]bool{}
		for _, f := range findings {
			checked[f.Check] = true
			switch f.Check {
			case "branch_protection.allow_force_pushes", "branch_protection.allow_deletions":
				if f.Status != StatusNotApplicable {
					t.Errorf("check %s: status = %q, want not_applicable", f.Check, f.Status)
				}
			default:
				if f.Status != StatusPass {
					t.Errorf("check %s: status = %q, want pass", f.Check, f.Status)
				}
			}
		}
		if !checked["branch_protection.allow_force_pushes"] || !checked["branch_protection.allow_deletions"] {
			t.Fatalf("got %+v, want findings for both unsupported checks", findings)
		}
	})
}
