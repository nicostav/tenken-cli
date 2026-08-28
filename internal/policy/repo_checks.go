package policy

import (
	"fmt"

	ghinternal "git.disroot.org/nicostav/tenken-cli/internal/github"
)

// EvaluateRepoSettings checks a collected repo's forking setting and
// CODEOWNERS presence against p (CI-CD_Testing_Checklist_v0.53.xlsx,
// "Source Code & Repo Config": Private Repository Forking is Restricted,
// CODEOWNERS Coverage).
func EvaluateRepoSettings(repo ghinternal.Repo, codeowners *ghinternal.CodeownersCheck, p Policy) []Finding {
	var findings []Finding

	forkStatus := StatusPass
	forkDetail := ""
	if repo.AllowForking != p.Repo.AllowForking {
		forkStatus = StatusFail
		forkDetail = fmt.Sprintf("allow_forking=%v, policy requires %v", repo.AllowForking, p.Repo.AllowForking)
	}
	findings = append(findings, Finding{Check: "repo.allow_forking", Status: forkStatus, Detail: forkDetail})

	const codeownersCheck = "repo.require_codeowners_file"
	switch {
	case codeowners.Unknown:
		findings = append(findings, Finding{
			Check:  codeownersCheck,
			Status: StatusUnknown,
			Detail: fmt.Sprintf("could not check for a CODEOWNERS file: %s", codeowners.UnknownReason),
		})
	case codeowners.Exists != p.Repo.RequireCodeownersFile:
		findings = append(findings, Finding{
			Check:  codeownersCheck,
			Status: StatusFail,
			Detail: fmt.Sprintf("codeowners file exists=%v, policy requires %v", codeowners.Exists, p.Repo.RequireCodeownersFile),
		})
	default:
		findings = append(findings, Finding{Check: codeownersCheck, Status: StatusPass})
	}

	return findings
}

// EvaluateWorkflowPermissions checks a collected repo's default Actions
// workflow token permissions against p (CI-CD_Testing_Checklist_v0.53.xlsx,
// "Pipeline Config": Minimal Pipeline Permissions).
func EvaluateWorkflowPermissions(collected *ghinternal.WorkflowPermissions, p Policy) Finding {
	const check = "workflows.default_permissions"

	if collected.Unknown {
		return Finding{
			Check:  check,
			Status: StatusUnknown,
			Detail: fmt.Sprintf("could not read default workflow permissions: %s", collected.UnknownReason),
		}
	}

	if collected.Default != p.Workflows.DefaultPermissions {
		return Finding{
			Check:  check,
			Status: StatusFail,
			Detail: fmt.Sprintf("default_permissions is %q, policy requires %q", collected.Default, p.Workflows.DefaultPermissions),
		}
	}
	return Finding{Check: check, Status: StatusPass}
}

// EvaluateSecurityFeatures checks a collected repo's built-in GitHub
// security & analysis feature status against p
// (CI-CD_Testing_Checklist_v0.53.xlsx, "Security Gates in Pipeline":
// Automated SAST on Pull Requests, Dependency & SCA Scanning, Pipeline
// Secrets Scanning; these are proxies -- see policy.example.yaml's
// security_features comments for what each does and doesn't verify).
func EvaluateSecurityFeatures(repo ghinternal.Repo, p Policy) []Finding {
	const enabled = "enabled"

	check := func(name string, status string, required bool) Finding {
		got := status == enabled
		if got == required {
			return Finding{Check: name, Status: StatusPass}
		}
		return Finding{
			Check:  name,
			Status: StatusFail,
			Detail: fmt.Sprintf("status=%q, policy requires enabled=%v", status, required),
		}
	}

	return []Finding{
		check("security_features.require_secret_scanning", repo.SecretScanningStatus, p.SecurityFeatures.RequireSecretScanning),
		check("security_features.require_secret_scanning_push_protection", repo.SecretScanningPushProtectionStatus, p.SecurityFeatures.RequireSecretScanningPushProtection),
		check("security_features.require_code_scanning", repo.AdvancedSecurityStatus, p.SecurityFeatures.RequireCodeScanning),
		check("security_features.require_dependabot_security_updates", repo.DependabotSecurityUpdatesStatus, p.SecurityFeatures.RequireDependabotSecurityUpdates),
	}
}
