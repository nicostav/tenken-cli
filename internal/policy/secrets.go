package policy

import (
	"fmt"
	"slices"

	ghinternal "git.disroot.org/nicostav/tenken-cli/internal/github"
)

// EvaluateSecretNames checks a collected repo's Actions secret/variable
// names -- never values -- against p.Secrets.DisallowDebugVariables
// (CI-CD_Testing_Checklist_v0.53.xlsx, "Secrets & Credentials": Verbose
// Logging Disabled in Production). Returns one Finding per configured
// disallowed name.
func EvaluateSecretNames(collected *ghinternal.SecretNames, p Policy) []Finding {
	const check = "secrets.disallow_debug_variables"

	if collected.Unknown {
		return []Finding{{
			Check:  check,
			Status: StatusUnknown,
			Detail: fmt.Sprintf("could not list secret/variable names: %s", collected.UnknownReason),
		}}
	}

	findings := make([]Finding, 0, len(p.Secrets.DisallowDebugVariables))
	for _, name := range p.Secrets.DisallowDebugVariables {
		status := StatusPass
		detail := ""
		if slices.Contains(collected.Names, name) {
			status = StatusFail
			detail = fmt.Sprintf("%s is set as a secret or variable on this repo", name)
		}
		findings = append(findings, Finding{Check: check, Target: name, Status: status, Detail: detail})
	}
	return findings
}
