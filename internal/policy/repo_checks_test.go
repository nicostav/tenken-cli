package policy

import (
	"testing"

	ghinternal "git.disroot.org/nicostav/tenken-cli/internal/github"
)

func TestEvaluateRepoSettings(t *testing.T) {
	pol := Policy{Repo: RepoPolicy{AllowForking: false, RequireCodeownersFile: true}}

	t.Run("compliant", func(t *testing.T) {
		repo := ghinternal.Repo{AllowForking: false}
		findings := EvaluateRepoSettings(repo, &ghinternal.CodeownersCheck{Exists: true}, pol)
		for _, f := range findings {
			if f.Status != StatusPass {
				t.Errorf("check %s: status = %q, want pass", f.Check, f.Status)
			}
		}
	})

	t.Run("forking allowed against a policy that disallows it fails only that check", func(t *testing.T) {
		repo := ghinternal.Repo{AllowForking: true}
		findings := EvaluateRepoSettings(repo, &ghinternal.CodeownersCheck{Exists: true}, pol)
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
		repo := ghinternal.Repo{AllowForking: false}
		findings := EvaluateRepoSettings(repo, &ghinternal.CodeownersCheck{Exists: false}, pol)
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
		repo := ghinternal.Repo{}
		findings := EvaluateRepoSettings(repo, &ghinternal.CodeownersCheck{Unknown: true}, pol)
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
}

func TestEvaluateWorkflowPermissions(t *testing.T) {
	pol := Policy{Workflows: WorkflowsPolicy{DefaultPermissions: "read"}}

	tests := []struct {
		name      string
		collected *ghinternal.WorkflowPermissions
		want      Status
	}{
		{"compliant", &ghinternal.WorkflowPermissions{Default: "read"}, StatusPass},
		{"non-compliant", &ghinternal.WorkflowPermissions{Default: "write"}, StatusFail},
		{"403 is reported unknown, never coerced to pass or fail", &ghinternal.WorkflowPermissions{Unknown: true}, StatusUnknown},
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
		repo := ghinternal.Repo{
			SecretScanningStatus:               "enabled",
			SecretScanningPushProtectionStatus: "enabled",
			AdvancedSecurityStatus:             "enabled",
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
		repo := ghinternal.Repo{} // every status field empty, as on a repo without GHAS
		findings := EvaluateSecurityFeatures(repo, pol)
		for _, f := range findings {
			if f.Status != StatusFail {
				t.Errorf("check %s: status = %q, want fail", f.Check, f.Status)
			}
		}
	})
}
