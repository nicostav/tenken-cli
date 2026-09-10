package policy

import (
	"fmt"
	"slices"

	"git.disroot.org/nicostav/tenken-cli/internal/secrets"
)

// ShouldScanRepo reports whether repoName is in scope for secret scanning
// under p.SecretScanning.Mode.
func ShouldScanRepo(repoName string, p Policy) bool {
	switch p.SecretScanning.Mode {
	case SecretScanModeAll:
		return true
	case SecretScanModeMarked:
		return slices.Contains(p.SecretScanning.IncludeRepos, repoName)
	default:
		return false
	}
}

// EvaluateSecretScan checks a repo's secret-scan result against
// p.SecretScanning -- ignoring any rule IDs in IgnoreRules (known false
// positives for this engagement) -- and returns one Finding per remaining
// match (CI-CD_Testing_Checklist_v0.53.xlsx, "Secrets & Credentials":
// hardcoded secrets in repo history). A repo with no remaining matches
// gets a single pass Finding, so the check still shows up in the report
// even when clean.
func EvaluateSecretScan(result *secrets.ScanResult, p Policy) []Finding {
	const check = "secret_scanning.finding"

	if result.Unknown {
		return []Finding{{
			Check:  check,
			Status: StatusUnknown,
			Detail: fmt.Sprintf("could not complete secret scan: %s", result.UnknownReason),
		}}
	}

	var findings []Finding
	for _, f := range result.Findings {
		if slices.Contains(p.SecretScanning.IgnoreRules, f.RuleID) {
			continue
		}
		findings = append(findings, Finding{
			Check:      check,
			Target:     fmt.Sprintf("%s:%d", f.File, f.StartLine),
			Status:     StatusFail,
			Detail:     fmt.Sprintf("rule %q matched at commit %s", f.RuleID, f.Commit),
			SecretScan: &f,
		})
	}
	if len(findings) == 0 {
		findings = append(findings, Finding{Check: check, Status: StatusPass})
	}
	return findings
}
