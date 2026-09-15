package policy

import (
	"fmt"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// EvaluateEnvironments checks a collected repo's environments against p,
// evaluating only the environments named in p.Environments.ProductionNames
// (CI-CD_Testing_Checklist_v0.53.xlsx, "Deployment Controls & Env
// Promotion": Manual Production Deployment Approval, Production
// Environment Protection Rules, Production Deployment Branch Restriction).
func EvaluateEnvironments(collected *scm.EnvironmentList, p Policy) []Finding {
	if collected.NotApplicable {
		return []Finding{{Check: "environments", Status: StatusNotApplicable, Detail: collected.NotApplicableReason}}
	}

	if collected.Unknown {
		return []Finding{{
			Check:  "environments",
			Status: StatusUnknown,
			Detail: fmt.Sprintf("could not list environments: %s", collected.UnknownReason),
		}}
	}

	isProduction := make(map[string]bool, len(p.Environments.ProductionNames))
	for _, name := range p.Environments.ProductionNames {
		isProduction[name] = true
	}

	var findings []Finding
	for _, env := range collected.Environments {
		if !isProduction[env.Name] {
			continue
		}

		if p.Environments.RequireReviewers {
			status := StatusPass
			detail := ""
			if env.RequiredReviewerCount < p.Environments.MinReviewers {
				status = StatusFail
				detail = fmt.Sprintf("required_reviewer_count=%d, policy requires >= %d", env.RequiredReviewerCount, p.Environments.MinReviewers)
			}
			findings = append(findings, Finding{Check: "environments.require_reviewers", Target: env.Name, Status: status, Detail: detail})
		}

		branchStatus := StatusPass
		branchDetail := ""
		if env.RequireBranchPolicy != p.Environments.RequireDeploymentBranchPolicy {
			branchStatus = StatusFail
			branchDetail = fmt.Sprintf("require_branch_policy=%v, policy requires %v", env.RequireBranchPolicy, p.Environments.RequireDeploymentBranchPolicy)
		}
		findings = append(findings, Finding{Check: "environments.require_deployment_branch_policy", Target: env.Name, Status: branchStatus, Detail: branchDetail})
	}

	return findings
}
