package policy

import (
	"testing"

	"github.com/nicostav/tenken-cli/internal/scm"
)

func TestEvaluateRepoSettings(t *testing.T) {
	pol := Policy{Repo: RepoPolicy{AllowForking: false, RequireCodeownersFile: true}}

	t.Run("compliant", func(t *testing.T) {
		repo := scm.Repo{AllowForking: false, AllowForkingKnown: true}
		findings := EvaluateRepoSettings(repo, &scm.CodeownersCheck{Exists: true}, pol)
		for _, f := range findings {
			if f.Status != StatusPass {
				t.Errorf("check %s: status = %q, want pass", f.Check, f.Status)
			}
		}
	})

	t.Run("forking allowed against a policy that disallows it fails only that check", func(t *testing.T) {
		repo := scm.Repo{AllowForking: true, AllowForkingKnown: true}
		findings := EvaluateRepoSettings(repo, &scm.CodeownersCheck{Exists: true}, pol)
		for _, f := range findings {
			switch f.Check {
			case "repo.allow_forking":
				if f.Status != StatusFail {
					t.Errorf("status = %q, want fail", f.Status)
				}
			case "repo.require_codeowners_file":
				if f.Status != StatusPass {
					t.Errorf("status = %q, want pass", f.Status)
				}
			}
		}
	})

	t.Run("missing codeowners file fails only that check", func(t *testing.T) {
		repo := scm.Repo{AllowForking: false, AllowForkingKnown: true}
		findings := EvaluateRepoSettings(repo, &scm.CodeownersCheck{Exists: false}, pol)
		for _, f := range findings {
			switch f.Check {
			case "repo.allow_forking":
				if f.Status != StatusPass {
					t.Errorf("status = %q, want pass", f.Status)
				}
			case "repo.require_codeowners_file":
				if f.Status != StatusFail {
					t.Errorf("status = %q, want fail", f.Status)
				}
			}
		}
	})

	t.Run("403 on codeowners check is reported unknown, never coerced to pass or fail", func(t *testing.T) {
		repo := scm.Repo{AllowForkingKnown: true}
		findings := EvaluateRepoSettings(repo, &scm.CodeownersCheck{Unknown: true}, pol)
		found := false
		for _, f := range findings {
			if f.Check == "repo.require_codeowners_file" {
				found = true
				if f.Status != StatusUnknown {
					t.Errorf("status = %q, want unknown", f.Status)
				}
			}
		}
		if !found {
			t.Fatal("expected a repo.require_codeowners_file finding")
		}
	})

	t.Run("provider with no allow-forking field is reported not applicable, never coerced to pass or fail", func(t *testing.T) {
		repo := scm.Repo{} // AllowForkingKnown left false
		findings := EvaluateRepoSettings(repo, &scm.CodeownersCheck{Exists: true}, pol)
		found := false
		for _, f := range findings {
			if f.Check == "repo.allow_forking" {
				found = true
				if f.Status != StatusNotApplicable {
					t.Errorf("status = %q, want not_applicable", f.Status)
				}
			}
		}
		if !found {
			t.Fatal("expected a repo.allow_forking finding")
		}
	})
}

func TestEvaluateWorkflowPermissions(t *testing.T) {
	pol := Policy{Workflows: WorkflowsPolicy{DefaultPermissions: "read"}}

	tests := []struct {
		name      string
		collected *scm.WorkflowPermissions
		want      Status
	}{
		{"compliant", &scm.WorkflowPermissions{Default: "read"}, StatusPass},
		{"non-compliant", &scm.WorkflowPermissions{Default: "write"}, StatusFail},
		{"403 is reported unknown, never coerced to pass or fail", &scm.WorkflowPermissions{Unknown: true}, StatusUnknown},
		{"not applicable on a provider with no default-permissions setting is never coerced to unknown or pass/fail",
			&scm.WorkflowPermissions{NotApplicable: true}, StatusNotApplicable},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EvaluateWorkflowPermissions(tt.collected, pol)
			if got.Status != tt.want {
				t.Errorf("status = %q, want %q (detail: %q)", got.Status, tt.want, got.Detail)
			}
		})
	}
}

func TestEvaluateSecurityFeatures(t *testing.T) {
	pol := Policy{SecurityFeatures: SecurityFeaturesPolicy{
		RequireSecretScanning:               true,
		RequireSecretScanningPushProtection: true,
		RequireCodeScanning:                 true,
		RequireDependabotSecurityUpdates:    true,
	}}

	t.Run("all enabled passes every check", func(t *testing.T) {
		repo := scm.Repo{
			SecurityFeaturesKnown:              true,
			SecretScanningStatus:               "enabled",
			SecretScanningPushProtectionStatus: "enabled",
			CodeScanningStatus:                 "enabled",
			DependabotSecurityUpdatesStatus:    "enabled",
		}
		findings := EvaluateSecurityFeatures(repo, pol)
		if len(findings) != 4 {
			t.Fatalf("got %d findings, want 4", len(findings))
		}
		for _, f := range findings {
			if f.Status != StatusPass {
				t.Errorf("check %s: status = %q, want pass", f.Check, f.Status)
			}
		}
	})

	t.Run("disabled or unreported status fails", func(t *testing.T) {
		repo := scm.Repo{SecurityFeaturesKnown: true} // every status field empty, as on a repo without GHAS
		findings := EvaluateSecurityFeatures(repo, pol)
		for _, f := range findings {
			if f.Status != StatusFail {
				t.Errorf("check %s: status = %q, want fail", f.Check, f.Status)
			}
		}
	})

	t.Run("provider with no built-in security features is reported not applicable, never coerced to pass or fail", func(t *testing.T) {
		repo := scm.Repo{} // SecurityFeaturesKnown left false
		findings := EvaluateSecurityFeatures(repo, pol)
		if len(findings) != 4 {
			t.Fatalf("got %d findings, want 4", len(findings))
		}
		for _, f := range findings {
			if f.Status != StatusNotApplicable {
				t.Errorf("check %s: status = %q, want not_applicable", f.Check, f.Status)
			}
		}
	})

	t.Run("statuses the provider has but this run couldn't see are unknown, never failed on the empty value", func(t *testing.T) {
		// e.g. an anonymous no-token run: GitHub hides security_and_analysis
		// from non-admin viewers even on public repos, so the statuses come
		// back empty -- that must not read as "disabled".
		repo := scm.Repo{
			SecurityFeaturesKnown:         true,
			SecurityFeaturesUnknown:       true,
			SecurityFeaturesUnknownReason: "requires an authenticated token",
		}
		findings := EvaluateSecurityFeatures(repo, pol)
		if len(findings) != 4 {
			t.Fatalf("got %d findings, want 4", len(findings))
		}
		for _, f := range findings {
			if f.Status != StatusUnknown {
				t.Errorf("check %s: status = %q, want unknown", f.Check, f.Status)
			}
		}
	})
	t.Run("one feature's own unknown reason marks only that check unknown", func(t *testing.T) {
		repo := scm.Repo{
			SecurityFeaturesKnown:                  true,
			SecretScanningStatus:                   "enabled",
			SecretScanningPushProtectionStatus:     "enabled",
			CodeScanningUnknownReason:              "token lacks permission",
			DependabotSecurityUpdatesStatus:        "enabled",
			DependabotSecurityUpdatesUnknownReason: "",
		}
		for _, f := range EvaluateSecurityFeatures(repo, pol) {
			want := StatusPass
			if f.Check == "security_features.require_code_scanning" {
				want = StatusUnknown
			}
			if f.Status != want {
				t.Errorf("check %s: status = %q, want %q", f.Check, f.Status, want)
			}
		}
	})
}
