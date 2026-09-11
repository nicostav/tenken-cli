package policy

import (
	"fmt"
	"slices"

	"git.disroot.org/nicostav/tenken-cli/internal/pipelines"
)

// ShouldScanRepoForPipelines reports whether repoName is in scope for
// pipeline scanning under p.PipelineScanning.Mode.
func ShouldScanRepoForPipelines(repoName string, p Policy) bool {
	switch p.PipelineScanning.Mode {
	case PipelineScanModeAll:
		return true
	case PipelineScanModeMarked:
		return slices.Contains(p.PipelineScanning.IncludeRepos, repoName)
	default:
		return false
	}
}

// EvaluatePipelineScan checks a repo's pipeline-scan result against
// p.PipelineScanning -- ignoring any rule IDs in IgnoreRules (known,
// accepted risks for this engagement) -- and returns one Finding per
// remaining match. A repo with no remaining matches gets a single pass
// Finding, so the check still shows up in the report even when clean.
func EvaluatePipelineScan(result *pipelines.ScanResult, p Policy) []Finding {
	const check = "pipeline_scanning.finding"

	if result.Unknown {
		return []Finding{{
			Check:  check,
			Status: StatusUnknown,
			Detail: fmt.Sprintf("could not complete pipeline scan: %s", result.UnknownReason),
		}}
	}

	var findings []Finding
	for _, f := range result.Findings {
		if slices.Contains(p.PipelineScanning.IgnoreRules, f.RuleID) {
			continue
		}
		target := f.Path
		if f.Line > 0 {
			target = fmt.Sprintf("%s:%d", f.Path, f.Line)
		}
		findings = append(findings, Finding{
			Check:        check,
			Target:       target,
			Status:       StatusFail,
			Detail:       fmt.Sprintf("rule %q (%s): %s", f.RuleID, f.Severity, f.Title),
			PipelineScan: &f,
		})
	}
	if len(findings) == 0 {
		findings = append(findings, Finding{Check: check, Status: StatusPass})
	}
	return findings
}
