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
	SecretScanning   SecretScanningPolicy   `yaml:"secret_scanning"`
	PipelineScanning PipelineScanningPolicy `yaml:"pipeline_scanning"`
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

// SecretScanningPolicy configures cloning repos locally and scanning their
// full commit history for leaked credentials with betterleaks
// (CI-CD_Testing_Checklist_v0.53.xlsx, "Secrets & Credentials": hardcoded
// secrets in repo history). Distinct from SecretsPolicy above, which only
// checks Actions secret/variable *names* via the GitHub API -- this
// clones and inspects actual repository content, so it's opt-in and
// scoped per engagement rather than always-on.
type SecretScanningPolicy struct {
	// Mode selects which repos are in scope: "all", "marked" (only
	// IncludeRepos), or "none". Defaults to "none" when the key is
	// omitted -- see SecretScanningEnabled -- so an existing engagement's
	// policy file doesn't silently start cloning every repo the first
	// time this key exists in the schema.
	Mode string `yaml:"mode"`

	// IncludeRepos lists repos to scan when Mode is "marked". Ignored
	// for any other Mode.
	IncludeRepos []string `yaml:"include_repos"`

	// Shallow clones only the tip commit of the default branch instead
	// of full history. Much faster, but misses secrets that were
	// committed and later deleted -- the main reason to run this check
	// at all -- so false (full history) is the recommended default.
	Shallow bool `yaml:"shallow"`

	// IgnoreRules lists betterleaks rule IDs treated as known false
	// positives for this engagement and excluded from findings.
	IgnoreRules []string `yaml:"ignore_rules"`

	// TimeoutSeconds bounds how long a single repo's clone+scan may run
	// before it's abandoned and reported as an unknown finding, so one
	// unexpectedly large repo can't stall the whole audit. 0 (the zero
	// value when omitted) means "use the tool's built-in default", not
	// "no timeout".
	TimeoutSeconds int `yaml:"timeout_seconds"`
}

// SecretScanModeAll, SecretScanModeMarked, and SecretScanModeNone are the
// valid values of SecretScanningPolicy.Mode.
const (
	SecretScanModeAll    = "all"
	SecretScanModeMarked = "marked"
	SecretScanModeNone   = "none"
)

// SecretScanningEnabled reports whether p.SecretScanning.Mode calls for
// any repo to be cloned and scanned. False for both "none" and an omitted
// key (Go's zero value "").
func SecretScanningEnabled(p Policy) bool {
	return p.SecretScanning.Mode == SecretScanModeAll || p.SecretScanning.Mode == SecretScanModeMarked
}

// PipelineScanningPolicy configures cloning repos locally and analyzing
// their CI/CD pipeline definitions (GitHub Actions workflows, etc.) for
// supply-chain risks with poutine -- not a GitHub API check, so it's not
// in the original checklist mapping example-policy.yml's other sections
// reference. Opt-in and off by default, same reasoning as
// SecretScanningPolicy: cloning every repo in an org is a lot more
// expensive than the API-only checks elsewhere. IncludeRepos is
// deliberately separate from SecretScanningPolicy.IncludeRepos -- an
// engagement may want secret scanning and pipeline scanning turned on
// for different, non-overlapping sets of repos.
type PipelineScanningPolicy struct {
	// Mode selects which repos are in scope: "all", "marked" (only
	// IncludeRepos), or "none". Defaults to "none" when the key is
	// omitted -- see PipelineScanningEnabled -- so an existing
	// engagement's policy file doesn't silently start cloning every repo
	// the first time this key exists in the schema.
	Mode string `yaml:"mode"`

	// IncludeRepos lists repos to scan when Mode is "marked". Ignored
	// for any other Mode.
	IncludeRepos []string `yaml:"include_repos"`

	// IgnoreRules lists poutine rule IDs treated as known/accepted risks
	// for this engagement and excluded from findings.
	IgnoreRules []string `yaml:"ignore_rules"`

	// TimeoutSeconds bounds how long a single repo's clone+scan may run
	// before it's abandoned and reported as an unknown finding, so one
	// unexpectedly large repo can't stall the whole audit. 0 (the zero
	// value when omitted) means "use the tool's built-in default", not
	// "no timeout".
	TimeoutSeconds int `yaml:"timeout_seconds"`
}

// PipelineScanModeAll, PipelineScanModeMarked, and PipelineScanModeNone
// are the valid values of PipelineScanningPolicy.Mode. Kept as their own
// constants (rather than reusing SecretScanModeAll etc.) so each policy
// block's valid values stay self-contained, even though the underlying
// strings are the same "all"/"marked"/"none" shape.
const (
	PipelineScanModeAll    = "all"
	PipelineScanModeMarked = "marked"
	PipelineScanModeNone   = "none"
)

// PipelineScanningEnabled reports whether p.PipelineScanning.Mode calls
// for any repo to be cloned and scanned. False for both "none" and an
// omitted key (Go's zero value "").
func PipelineScanningEnabled(p Policy) bool {
	return p.PipelineScanning.Mode == PipelineScanModeAll || p.PipelineScanning.Mode == PipelineScanModeMarked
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
