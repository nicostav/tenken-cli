package policy

import (
	"fmt"

	ghinternal "git.disroot.org/nicostav/tenken-cli/internal/github"
)

// EvaluateRunners checks each of an org's collected self-hosted runners
// against p (CI-CD_Testing_Checklist_v0.53.xlsx, "Runner & Agent
// Security": Ephemeral Runner Enforcement).
//
// "No Self-Hosted Runners on Public Repos" from the same checklist section
// is not evaluated here -- it needs cross-referencing each runner group's
// repository access against repo visibility, which this collection layer
// doesn't resolve yet (see policy.example.yaml's runners comments).
func EvaluateRunners(collected *ghinternal.RunnerList, p Policy) []Finding {
	if collected.Unknown {
		return []Finding{{
			Check:  "runners.require_ephemeral",
			Status: StatusUnknown,
			Detail: fmt.Sprintf("could not list organization runners: %s", collected.UnknownReason),
		}}
	}

	if !p.Runners.RequireEphemeral {
		return nil
	}

	findings := make([]Finding, 0, len(collected.Runners))
	for _, r := range collected.Runners {
		status := StatusPass
		detail := ""
		if !r.Ephemeral {
			status = StatusFail
			detail = "ephemeral=false, policy requires true"
		}
		findings = append(findings, Finding{Check: "runners.require_ephemeral", Target: r.Name, Status: status, Detail: detail})
	}
	return findings
}
