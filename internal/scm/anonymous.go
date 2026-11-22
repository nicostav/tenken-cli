package scm

import "context"

// anonymousReason is the UnknownReason reported by Anonymous's overrides
// for every check that needs an authenticated token. It deliberately says
// "requires an authenticated token" rather than pointing at a specific
// HTTP status: anonymously, admin-only endpoints on public repos usually
// answer 404 (indistinguishable from "not configured" to the underlying
// provider implementation) rather than 403, so the reason must not claim
// a status the provider never sent.
const anonymousReason = "requires an authenticated token; not visible in an anonymous (no-token) scan"

// Anonymous wraps c for an unauthenticated (no-token) run against a public
// target. Publicly readable methods (ListBranches, HasCodeownersFile) pass
// through untouched, and ListRepos/GetRepo pass through with one exception:
// the security-feature statuses are flagged unreadable (see
// markSecurityFeaturesUnknown), since GitHub hides them from non-admin
// viewers even on public repos. A public repo's branches, CODEOWNERS file,
// and basic metadata are exactly what an anonymous scan can still verify.
//
// Everything that requires authentication is forced to Unknown with
// anonymousReason instead of being asked for real, for two reasons:
//
//   - Some endpoints answer 404 anonymously on a public repo, and the
//     provider implementations (correctly, for authenticated runs)
//     read 404 as a verified negative -- e.g. GetBranchProtection maps it
//     to Protected=false. Letting that through anonymously would report
//     "verified: no protection configured" on a check that was never
//     actually performed, which CLAUDE.md's "Auth" section forbids.
//     GetBranchProtection is therefore short-circuited, never called.
//   - Others (secrets, workflow permissions, environments, org-level
//     settings) error out anonymously; those are called through so a
//     provider whose answer is genuinely feature-independent (NotApplicable,
//     e.g. Forgejo's environments) keeps that more precise outcome, but any
//     error or already-Unknown result is rewritten to Unknown with
//     anonymousReason.
//
// TokenExpiration reports checkable=false: with no token there is nothing
// to introspect.
func Anonymous(c Client) Client { return anonymousClient{c} }

type anonymousClient struct{ Client }

// GetBranchProtection is short-circuited rather than passed through -- see
// Anonymous's doc comment on why an anonymous 404 must never be read as
// Protected=false.
func (a anonymousClient) GetBranchProtection(ctx context.Context, owner, repo, branch string) (*BranchProtection, error) {
	return &BranchProtection{Branch: branch, Unknown: true, UnknownReason: anonymousReason}, nil
}

func (a anonymousClient) GetDefaultWorkflowPermissions(ctx context.Context, owner, repo string) (*WorkflowPermissions, error) {
	r, err := a.Client.GetDefaultWorkflowPermissions(ctx, owner, repo)
	if err != nil || r == nil || r.Unknown {
		return &WorkflowPermissions{Unknown: true, UnknownReason: anonymousReason}, nil
	}
	return r, nil // NotApplicable (or, unexpectedly, a real value) is kept as-is
}

func (a anonymousClient) ListEnvironments(ctx context.Context, owner, repo string) (*EnvironmentList, error) {
	r, err := a.Client.ListEnvironments(ctx, owner, repo)
	if err != nil || r == nil || r.Unknown {
		return &EnvironmentList{Unknown: true, UnknownReason: anonymousReason}, nil
	}
	return r, nil
}

func (a anonymousClient) ListRepoSecretAndVariableNames(ctx context.Context, owner, repo string) (*SecretNames, error) {
	r, err := a.Client.ListRepoSecretAndVariableNames(ctx, owner, repo)
	if err != nil || r == nil || r.Unknown {
		return &SecretNames{Unknown: true, UnknownReason: anonymousReason}, nil
	}
	return r, nil
}

func (a anonymousClient) GetOrgSettings(ctx context.Context, org string) (*OrgSettings, error) {
	r, err := a.Client.GetOrgSettings(ctx, org)
	if err != nil || r == nil || r.Unknown || !r.NotApplicable {
		// Anonymously, GitHub's org object omits the admin-only fields
		// (default repository permission, 2FA requirement) even for public
		// orgs, so a *successful* response still can't answer this check --
		// report Unknown rather than letting the zero values evaluate as a
		// verified "read"/"disabled". A provider with no such setting at
		// all (NotApplicable, e.g. Forgejo) keeps that more precise outcome.
		return &OrgSettings{Unknown: true, UnknownReason: anonymousReason}, nil
	}
	return r, nil
}

func (a anonymousClient) ListOutsideCollaborators(ctx context.Context, org string) (*OutsideCollaborators, error) {
	r, err := a.Client.ListOutsideCollaborators(ctx, org)
	if err != nil || r == nil || r.Unknown {
		return &OutsideCollaborators{Unknown: true, UnknownReason: anonymousReason}, nil
	}
	return r, nil
}

func (a anonymousClient) GetOrgActionsPermissions(ctx context.Context, org string) (*OrgActionsPermissions, error) {
	r, err := a.Client.GetOrgActionsPermissions(ctx, org)
	if err != nil || r == nil || r.Unknown {
		return &OrgActionsPermissions{Unknown: true, UnknownReason: anonymousReason}, nil
	}
	return r, nil
}

func (a anonymousClient) ListOrganizationRunners(ctx context.Context, org string) (*RunnerList, error) {
	r, err := a.Client.ListOrganizationRunners(ctx, org)
	if err != nil || r == nil || r.Unknown {
		return &RunnerList{Unknown: true, UnknownReason: anonymousReason}, nil
	}
	return r, nil
}

func (a anonymousClient) TokenExpiration(ctx context.Context) (expiration string, checkable bool, err error) {
	return "", false, nil
}

// markSecurityFeaturesUnknown flags r's security-feature statuses as
// unreadable for this anonymous run, but only when the provider actually
// has such fields -- a provider without them (SecurityFeaturesKnown=false,
// e.g. Forgejo) keeps its more precise NotApplicable outcome. GitHub hides
// security_and_analysis from non-admin viewers even on public repos, so
// anonymously the statuses come back empty and must not be evaluated as
// "disabled" -- see scm.Repo.SecurityFeaturesUnknown.
func markSecurityFeaturesUnknown(r *Repo) {
	if r != nil && r.SecurityFeaturesKnown {
		r.SecurityFeaturesUnknown = true
		r.SecurityFeaturesUnknownReason = anonymousReason
	}
}

func (a anonymousClient) GetRepo(ctx context.Context, owner, repo string) (*Repo, error) {
	r, err := a.Client.GetRepo(ctx, owner, repo)
	if err != nil {
		return nil, err
	}
	markSecurityFeaturesUnknown(r)
	return r, nil
}

func (a anonymousClient) ListRepos(ctx context.Context, org string) ([]Repo, error) {
	repos, err := a.Client.ListRepos(ctx, org)
	if err != nil {
		return nil, err
	}
	for i := range repos {
		markSecurityFeaturesUnknown(&repos[i])
	}
	return repos, nil
}
