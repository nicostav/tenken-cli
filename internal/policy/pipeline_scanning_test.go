package policy

import (
	"testing"

	"git.disroot.org/nicostav/tenken-cli/internal/pipelines"
)

func TestShouldScanRepoForPipelines(t *testing.T) {
	tests := []struct {
		name string
		mode string
		want bool
	}{
		{"mode all scans every repo", PipelineScanModeAll, true},
		{"mode marked scans a listed repo", PipelineScanModeMarked, true},
		{"mode none scans nothing", PipelineScanModeNone, false},
		{"omitted mode defaults to not scanning", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pol := Policy{PipelineScanning: PipelineScanningPolicy{Mode: tt.mode, IncludeRepos: []string{"payments-api"}}}
			if got := ShouldScanRepoForPipelines("payments-api", pol); got != tt.want {
				t.Errorf("ShouldScanRepoForPipelines(%q, mode=%q) = %v, want %v", "payments-api", tt.mode, got, tt.want)
			}
		})
	}

	t.Run("mode marked does not scan an unlisted repo", func(t *testing.T) {
		pol := Policy{PipelineScanning: PipelineScanningPolicy{Mode: PipelineScanModeMarked, IncludeRepos: []string{"payments-api"}}}
		if ShouldScanRepoForPipelines("unrelated-repo", pol) {
			t.Error("ShouldScanRepoForPipelines(unlisted repo) = true, want false")
		}
	})
}

func TestPipelineScanningEnabled(t *testing.T) {
	tests := []struct {
		mode string
		want bool
	}{
		{PipelineScanModeAll, true},
		{PipelineScanModeMarked, true},
		{PipelineScanModeNone, false},
		{"", false},
	}
	for _, tt := range tests {
		pol := Policy{PipelineScanning: PipelineScanningPolicy{Mode: tt.mode}}
		if got := PipelineScanningEnabled(pol); got != tt.want {
			t.Errorf("PipelineScanningEnabled(mode=%q) = %v, want %v", tt.mode, got, tt.want)
		}
	}
}

func TestEvaluatePipelineScan(t *testing.T) {
	pol := Policy{PipelineScanning: PipelineScanningPolicy{IgnoreRules: []string{"unpinned-action"}}}

	t.Run("no findings passes", func(t *testing.T) {
		findings := EvaluatePipelineScan(&pipelines.ScanResult{}, pol)
		if len(findings) != 1 || findings[0].Status != StatusPass {
			t.Fatalf("got %+v, want a single pass finding", findings)
		}
	})

	t.Run("a match fails with path and line detail", func(t *testing.T) {
		result := &pipelines.ScanResult{Findings: []pipelines.Finding{
			{RuleID: "known-vulnerability", Title: "Known vulnerability", Severity: "error", Path: ".github/workflows/ci.yml", Line: 12, Job: "build"},
		}}
		findings := EvaluatePipelineScan(result, pol)
		if len(findings) != 1 {
			t.Fatalf("got %d findings, want 1", len(findings))
		}
		f := findings[0]
		if f.Status != StatusFail {
			t.Errorf("status = %q, want fail", f.Status)
		}
		if f.Target != ".github/workflows/ci.yml:12" {
			t.Errorf("target = %q, want .github/workflows/ci.yml:12", f.Target)
		}
		if f.PipelineScan == nil || f.PipelineScan.RuleID != "known-vulnerability" {
			t.Errorf("PipelineScan = %+v, want the raw match carried through for report rendering", f.PipelineScan)
		}
	})

	t.Run("a match on an ignored rule is excluded, leaving a pass", func(t *testing.T) {
		result := &pipelines.ScanResult{Findings: []pipelines.Finding{
			{RuleID: "unpinned-action", Path: ".github/workflows/ci.yml", Line: 3},
		}}
		findings := EvaluatePipelineScan(result, pol)
		if len(findings) != 1 || findings[0].Status != StatusPass {
			t.Fatalf("got %+v, want a single pass finding", findings)
		}
	})

	t.Run("an incomplete scan is reported unknown, never coerced to pass or fail", func(t *testing.T) {
		result := &pipelines.ScanResult{Unknown: true, UnknownReason: "could not open local repo: not a git repository"}
		findings := EvaluatePipelineScan(result, pol)
		if len(findings) != 1 || findings[0].Status != StatusUnknown {
			t.Fatalf("got %+v, want a single StatusUnknown finding", findings)
		}
	})
}
