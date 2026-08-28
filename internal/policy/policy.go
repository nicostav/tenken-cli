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
}

// OrgPolicy holds org-level policy thresholds.
type OrgPolicy struct {
	// AllowedActions is the required value of the org's Actions
	// "allowed_actions" setting (e.g. "selected", "local_only", "all").
	AllowedActions string `yaml:"allowed_actions"`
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
