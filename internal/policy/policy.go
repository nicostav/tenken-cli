// Package policy loads a per-engagement YAML policy configuration and
// evaluates collected github structs against it. It makes no API calls and
// does no output formatting -- see CLAUDE.md's "Architecture" section.
package policy

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Policy is the per-engagement policy configuration loaded from YAML via
// --policy. Thresholds live here rather than in the evaluation logic, so a
// customer's requirements can change without a rebuild.
type Policy struct {
	Org              OrgPolicy              `yaml:"org"`
	BranchProtection BranchProtectionPolicy `yaml:"branch_protection"`
	Repo             RepoPolicy             `yaml:"repo"`
	Workflows        WorkflowsPolicy        `yaml:"workflows"`
	SecurityFeatures SecurityFeaturesPolicy `yaml:"security_features"`
	Environments     EnvironmentsPolicy     `yaml:"environments"`
	Runners          RunnersPolicy          `yaml:"runners"`
	Secrets          SecretsPolicy          `yaml:"secrets"`
}

// OrgPolicy holds org-level policy thresholds.
type OrgPolicy struct {
	// AllowedActions is the required value of the org's Actions
	// "allowed_actions" setting (e.g. "selected", "local_only", "all").
	AllowedActions string `yaml:"allowed_actions"`

	// DefaultRepositoryPermission is the required value of the org's
	// default repository permission (e.g. "read", "write", "admin", "none").
	DefaultRepositoryPermission string `yaml:"default_repository_permission"`

	RequireTwoFactorAuthentication bool `yaml:"require_two_factor_authentication"`

	// OutsideCollaboratorsMax is an optional upper bound on the org's
	// outside collaborator count. Nil (key omitted from YAML) means the
	// count is only reported, not evaluated pass/fail, since "reviewed
	// and limited" is ultimately a human judgment this tool can only
	// inform, not decide.
	OutsideCollaboratorsMax *int `yaml:"outside_collaborators_max"`
}

// RepoPolicy holds repo-level policy thresholds, evaluated per repo.
type RepoPolicy struct {
	RequireCodeownersFile bool `yaml:"require_codeowners_file"`
	AllowForking          bool `yaml:"allow_forking"`
}

// WorkflowsPolicy holds Actions workflow token permission thresholds.
type WorkflowsPolicy struct {
	// DefaultPermissions is the required value of a repo's default
	// GITHUB_TOKEN permissions for Actions workflows (e.g. "read", "write").
	DefaultPermissions string `yaml:"default_permissions"`
}

// SecurityFeaturesPolicy holds GitHub's built-in security & analysis
// feature requirements, evaluated per repo from Repository.SecurityAndAnalysis.
type SecurityFeaturesPolicy struct {
	RequireSecretScanning               bool `yaml:"require_secret_scanning"`
	RequireSecretScanningPushProtection bool `yaml:"require_secret_scanning_push_protection"`
	RequireCodeScanning                 bool `yaml:"require_code_scanning"`
	RequireDependabotSecurityUpdates    bool `yaml:"require_dependabot_security_updates"`
}

// EnvironmentsPolicy holds required protection settings for GitHub
// Environments matching ProductionNames.
type EnvironmentsPolicy struct {
	ProductionNames []string `yaml:"production_names"`

	RequireReviewers bool `yaml:"require_reviewers"`
	MinReviewers     int  `yaml:"min_reviewers"`

	RequireDeploymentBranchPolicy bool `yaml:"require_deployment_branch_policy"`

	// AllowedDeploymentBranches is not currently evaluated -- see
	// CLAUDE.md's "Policy configuration": the collection layer only
	// resolves whether a branch policy exists (protected_branches or
	// custom_branch_policies), not the specific branch name patterns a
	// custom policy allows, which would need a second per-environment API
	// call. Kept here so the schema is ready once that's added.
	AllowedDeploymentBranches []string `yaml:"allowed_deployment_branches"`
}

// RunnersPolicy holds self-hosted Actions runner requirements.
type RunnersPolicy struct {
	RequireEphemeral bool `yaml:"require_ephemeral"`
}

// SecretsPolicy holds Actions secret/variable name checks -- names only,
// never values, per CLAUDE.md's "Auth" section.
type SecretsPolicy struct {
	DisallowDebugVariables []string `yaml:"disallow_debug_variables"`
}

// BranchProtectionPolicy holds the required branch protection settings,
// applied to every branch matching Patterns on every repo in scope.
type BranchProtectionPolicy struct {
	// Patterns are glob patterns (path.Match syntax, e.g. "release/*")
	// matched against branch names to decide which branches this policy
	// applies to.
	Patterns []string `yaml:"patterns"`

	// Required is whether the branch must have protection enabled at
	// all. When false, the remaining fields are not evaluated for an
	// unprotected branch.
	Required bool `yaml:"required"`

	RequirePullRequest           bool `yaml:"require_pull_request"`
	RequiredApprovingReviewCount int  `yaml:"required_approving_review_count"`
	DismissStaleReviews          bool `yaml:"dismiss_stale_reviews"`
	RequireCodeOwnerReviews      bool `yaml:"require_code_owner_reviews"`
	EnforceAdmins                bool `yaml:"enforce_admins"`
	AllowForcePushes             bool `yaml:"allow_force_pushes"`
	AllowDeletions               bool `yaml:"allow_deletions"`
	RequireSignedCommits         bool `yaml:"require_signed_commits"`
}

// Load reads and parses a policy YAML file from path.
func Load(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy file: %w", err)
	}
	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return Policy{}, fmt.Errorf("parse policy file: %w", err)
	}
	return p, nil
}
