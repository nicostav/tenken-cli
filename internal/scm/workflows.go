package scm

// WorkflowPermissions is the collection layer's view of a repo's default
// GITHUB_TOKEN-equivalent permissions for Actions/CI workflows (e.g. "read"
// or "write").
type WorkflowPermissions struct {
	Default       string
	Unknown       bool
	UnknownReason string

	// NotApplicable is true when the provider has no per-repo (or org)
	// setting for the default token permissions Actions workflows run
	// with -- Forgejo Actions has no such configurable default exposed
	// via its API (see internal/gitea's package doc comment). Default is
	// meaningless when this is true.
	NotApplicable       bool
	NotApplicableReason string
}

// Environment is the collection layer's view of one repository environment.
//
// RequiredReviewerCount only reflects environments where the provider
// returned a "required reviewers" protection rule -- it does not
// distinguish "0 reviewers configured" from "no such rule exists", since
// GitHub's own response doesn't make that distinction either.
//
// RequireBranchPolicy is set from the environment's deployment-branch-
// policy configuration; this collection layer does not resolve the
// *specific* branch names a custom policy allows.
type Environment struct {
	Name                  string
	RequiredReviewerCount int
	RequireBranchPolicy   bool
}

// EnvironmentList is the collection layer's view of a repository's
// environments. Unknown is true only on a 403 -- see CLAUDE.md's "Auth"
// section.
type EnvironmentList struct {
	Environments  []Environment
	Unknown       bool
	UnknownReason string

	// NotApplicable is true when the provider has no concept of
	// deployment environments at all -- Forgejo has none (see
	// internal/gitea's package doc comment). Environments is meaningless
	// (always empty) when this is true.
	NotApplicable       bool
	NotApplicableReason string
}

// SecretNames is the collection layer's view of the names of a repo's
// Actions secrets and variables -- names only, never values, per
// CLAUDE.md's "Auth" section. Unknown is true only on a 403.
type SecretNames struct {
	Names         []string
	Unknown       bool
	UnknownReason string
}

// Runner is the collection layer's view of one self-hosted Actions runner.
type Runner struct {
	Name      string
	Ephemeral bool
}

// RunnerList is the collection layer's view of an org's self-hosted
// runners. Unknown is true only on a 403 -- see CLAUDE.md's "Auth" section.
type RunnerList struct {
	Runners       []Runner
	Unknown       bool
	UnknownReason string
}
