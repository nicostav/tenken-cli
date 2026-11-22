// Package scm defines the collection layer's provider-agnostic contract:
// the Client interface every source-control provider implementation
// (internal/github, internal/gitea) satisfies, and the plain Go structs
// those implementations return. It holds no policy logic and does no
// output formatting -- see CLAUDE.md's "Architecture" section, which this
// package sits inside of as the shared vocabulary between providers and
// the policy/report layers.
//
// A provider's actual API can lack a feature GitHub has (e.g. Forgejo has
// no Environments or org-wide Actions permissions concept at all). That is
// a third outcome, distinct from both "verified compliant/non-compliant"
// and Unknown ("couldn't verify due to a scope/permission problem") --
// see NotApplicable on the structs below, and CLAUDE.md's "Auth" section
// on why Unknown must never collapse into a pass/fail. A struct with
// NotApplicable=true was never asked to answer the question at all,
// whereas Unknown=true means the question was asked and refused.
package scm

import "context"

// Provider identifies which source-control platform a Client talks to.
type Provider string

// ProviderGitHub and ProviderGitea are the supported values of Provider.
// Forgejo is covered by ProviderGitea -- see internal/gitea's package doc
// comment for why one implementation covers both.
const (
	ProviderGitHub Provider = "github"
	ProviderGitea  Provider = "gitea"
)

// Client is the collection layer's provider-agnostic interface: every
// method call it makes maps to one REST call (or a paginated series of
// calls) against a specific provider. Implementations wrap that provider's
// SDK or REST API and return the structs defined in this package -- no
// policy logic, no output formatting, per CLAUDE.md's "Architecture"
// section.
type Client interface {
	// ListRepos lists every repository in org, across all pages. A 403 is
	// returned as a plain error rather than an Unknown result -- without
	// the repo list there is no way to enumerate what to check, so this
	// is a hard prerequisite failure, not a per-check "couldn't verify".
	ListRepos(ctx context.Context, org string) ([]Repo, error)

	// GetRepo fetches a single repository owner/repo. Used by the
	// single-repo scan mode instead of ListRepos, where the target is
	// explicit. A 404 is a plain error, not an Unknown result: the repo
	// being scanned is the run's explicit target, so "not found" (which
	// is also how providers report a repo that isn't public) is a hard
	// prerequisite failure.
	GetRepo(ctx context.Context, owner, repo string) (*Repo, error)

	// ListBranches lists every branch name in owner/repo, across all pages.
	ListBranches(ctx context.Context, owner, repo string) (*BranchList, error)

	// GetBranchProtection fetches the protection settings for
	// owner/repo@branch.
	GetBranchProtection(ctx context.Context, owner, repo, branch string) (*BranchProtection, error)

	// HasCodeownersFile checks owner/repo for a CODEOWNERS file at any
	// location the provider recognizes.
	HasCodeownersFile(ctx context.Context, owner, repo string) (*CodeownersCheck, error)

	// GetDefaultWorkflowPermissions fetches owner/repo's default Actions
	// workflow token permissions.
	GetDefaultWorkflowPermissions(ctx context.Context, owner, repo string) (*WorkflowPermissions, error)

	// ListEnvironments lists every deployment environment in owner/repo,
	// across all pages.
	ListEnvironments(ctx context.Context, owner, repo string) (*EnvironmentList, error)

	// ListRepoSecretAndVariableNames lists the names (never values) of
	// every Actions secret and variable defined on owner/repo, across all
	// pages.
	ListRepoSecretAndVariableNames(ctx context.Context, owner, repo string) (*SecretNames, error)

	// GetOrgSettings fetches org-wide member/repo permission settings.
	GetOrgSettings(ctx context.Context, org string) (*OrgSettings, error)

	// ListOutsideCollaborators counts org's outside collaborators, across
	// all pages.
	ListOutsideCollaborators(ctx context.Context, org string) (*OutsideCollaborators, error)

	// GetOrgActionsPermissions fetches the Actions permissions policy for
	// org.
	GetOrgActionsPermissions(ctx context.Context, org string) (*OrgActionsPermissions, error)

	// ListOrganizationRunners lists every self-hosted Actions runner
	// registered to org, across all pages.
	ListOrganizationRunners(ctx context.Context, org string) (*RunnerList, error)

	// TokenExpiration reports the current token's expiration, when the
	// provider's API exposes it. Checkable is false when the provider has
	// no way to introspect the token it was given at all -- distinct from
	// Expiration=="" (introspection worked, and confirmed no expiration
	// is set).
	TokenExpiration(ctx context.Context) (expiration string, checkable bool, err error)
}

// Validator is implemented by a Client whose provider can't be inferred
// unambiguously from its URL alone (see internal/gitea's Validate) and
// needs a cheap, explicit "does this host actually look like the provider
// we assumed" check before a full audit runs against it. GitHub.com is
// exempt -- its hostname is unambiguous -- so github.Client doesn't
// implement this; callers should type-assert for it rather than requiring
// it on every Client.
type Validator interface {
	Validate(ctx context.Context) error
}
