package policy

import (
	"fmt"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// EvaluateOrgSettings checks a collected org's member/repo permission
// settings against p, returning one Finding per checklist item
// (CI-CD_Testing_Checklist_v0.53.xlsx, "Access Control": Least-Privilege
// Organization Role Assignment -- base permission and 2FA halves).
func EvaluateOrgSettings(collected *scm.OrgSettings, p Policy) []Finding {
	if collected.NotApplicable {
		return []Finding{
			{Check: "org.default_repository_permission", Status: StatusNotApplicable, Detail: collected.NotApplicableReason},
			{Check: "org.require_two_factor_authentication", Status: StatusNotApplicable, Detail: collected.NotApplicableReason},
		}
	}

	if collected.Unknown {
		return []Finding{{
			Check:  "org.default_repository_permission",
			Status: StatusUnknown,
			Detail: fmt.Sprintf("could not read org settings: %s", collected.UnknownReason),
		}}
	}

	var findings []Finding

	permStatus := StatusPass
	permDetail := ""
	if collected.DefaultRepositoryPermission != p.Org.DefaultRepositoryPermission {
		permStatus = StatusFail
		permDetail = fmt.Sprintf("default_repository_permission is %q, policy requires %q",
			collected.DefaultRepositoryPermission, p.Org.DefaultRepositoryPermission)
	}
	findings = append(findings, Finding{Check: "org.default_repository_permission", Status: permStatus, Detail: permDetail})

	tfaStatus := StatusPass
	tfaDetail := ""
	if collected.TwoFactorRequirementEnabled != p.Org.RequireTwoFactorAuthentication {
		tfaStatus = StatusFail
		tfaDetail = fmt.Sprintf("two_factor_requirement_enabled=%v, policy requires %v",
			collected.TwoFactorRequirementEnabled, p.Org.RequireTwoFactorAuthentication)
	}
	findings = append(findings, Finding{Check: "org.require_two_factor_authentication", Status: tfaStatus, Detail: tfaDetail})

	return findings
}

// EvaluateOutsideCollaborators checks a collected outside-collaborator
// count against p's optional upper bound. It returns no findings if
// p.Org.OutsideCollaboratorsMax is unset -- the count is reported in the
// org report's raw collected data either way, but with no configured
// threshold there is nothing to evaluate pass/fail.
func EvaluateOutsideCollaborators(collected *scm.OutsideCollaborators, p Policy) []Finding {
	const check = "org.outside_collaborators_max"

	if collected.NotApplicable {
		return []Finding{{Check: check, Status: StatusNotApplicable, Detail: collected.NotApplicableReason}}
	}

	if collected.Unknown {
		return []Finding{{
			Check:  check,
			Status: StatusUnknown,
			Detail: fmt.Sprintf("could not list outside collaborators: %s", collected.UnknownReason),
		}}
	}

	if p.Org.OutsideCollaboratorsMax == nil {
		return nil
	}

	max := *p.Org.OutsideCollaboratorsMax
	if collected.Count > max {
		return []Finding{{
			Check:  check,
			Status: StatusFail,
			Detail: fmt.Sprintf("%d outside collaborators, policy allows at most %d", collected.Count, max),
		}}
	}
	return []Finding{{Check: check, Status: StatusPass}}
}
