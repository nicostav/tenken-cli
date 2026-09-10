package policy

import (
	"testing"

	"git.disroot.org/nicostav/tenken-cli/internal/secrets"
)

func TestShouldScanRepo(t *testing.T) {
	tests := []struct {
		name string
		mode string
		want bool
	}{
		{"mode all scans every repo", SecretScanModeAll, true},
		{"mode marked scans a listed repo", SecretScanModeMarked, true},
		{"mode none scans nothing", SecretScanModeNone, false},
		{"omitted mode defaults to not scanning", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pol := Policy{SecretScanning: SecretScanningPolicy{Mode: tt.mode, IncludeRepos: []string{"payments-api"}}}
			if got := ShouldScanRepo("payments-api", pol); got != tt.want {
				t.Errorf("ShouldScanRepo(%q, mode=%q) = %v, want %v", "payments-api", tt.mode, got, tt.want)
			}
		})
	}

	t.Run("mode marked does not scan an unlisted repo", func(t *testing.T) {
		pol := Policy{SecretScanning: SecretScanningPolicy{Mode: SecretScanModeMarked, IncludeRepos: []string{"payments-api"}}}
		if ShouldScanRepo("unrelated-repo", pol) {
			t.Error("ShouldScanRepo(unlisted repo) = true, want false")
		}
	})
}

func TestSecretScanningEnabled(t *testing.T) {
	tests := []struct {
		mode string
		want bool
	}{
		{SecretScanModeAll, true},
		{SecretScanModeMarked, true},
		{SecretScanModeNone, false},
		{"", false},
	}
	for _, tt := range tests {
		pol := Policy{SecretScanning: SecretScanningPolicy{Mode: tt.mode}}
		if got := SecretScanningEnabled(pol); got != tt.want {
			t.Errorf("SecretScanningEnabled(mode=%q) = %v, want %v", tt.mode, got, tt.want)
		}
	}
}

func TestEvaluateSecretScan(t *testing.T) {
	pol := Policy{SecretScanning: SecretScanningPolicy{IgnoreRules: []string{"generic-api-key"}}}

	t.Run("no findings passes", func(t *testing.T) {
		findings := EvaluateSecretScan(&secrets.ScanResult{}, pol)
		if len(findings) != 1 || findings[0].Status != StatusPass {
			t.Fatalf("got %+v, want a single pass finding", findings)
		}
	})

	t.Run("a match fails with location and commit detail", func(t *testing.T) {
		result := &secrets.ScanResult{Findings: []secrets.Finding{
			{RuleID: "aws-access-key", File: "config/deploy.sh", StartLine: 12, Commit: "abc123"},
		}}
		findings := EvaluateSecretScan(result, pol)
		if len(findings) != 1 {
			t.Fatalf("got %d findings, want 1", len(findings))
		}
		f := findings[0]
		if f.Status != StatusFail {
			t.Errorf("status = %q, want fail", f.Status)
		}
		if f.Target != "config/deploy.sh:12" {
			t.Errorf("target = %q, want config/deploy.sh:12", f.Target)
		}
		if f.SecretScan == nil || f.SecretScan.RuleID != "aws-access-key" {
			t.Errorf("SecretScan = %+v, want the raw match carried through for report rendering", f.SecretScan)
		}
	})

	t.Run("a match on an ignored rule is excluded, leaving a pass", func(t *testing.T) {
		result := &secrets.ScanResult{Findings: []secrets.Finding{
			{RuleID: "generic-api-key", File: "test/fixture.go", StartLine: 3},
		}}
		findings := EvaluateSecretScan(result, pol)
		if len(findings) != 1 || findings[0].Status != StatusPass {
			t.Fatalf("got %+v, want a single pass finding", findings)
		}
	})

	t.Run("an incomplete scan is reported unknown, never coerced to pass or fail", func(t *testing.T) {
		result := &secrets.ScanResult{Unknown: true, UnknownReason: "clone failed: repository not found"}
		findings := EvaluateSecretScan(result, pol)
		if len(findings) != 1 || findings[0].Status != StatusUnknown {
			t.Fatalf("got %+v, want a single StatusUnknown finding", findings)
		}
	})
}
