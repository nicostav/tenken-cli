package github

import (
	"context"
	"fmt"

	gogithub "github.com/google/go-github/v90/github"
)

// Repo is the collection layer's view of a repository. Fields beyond
// Name/Archived are populated straight from the ListByOrg response, which
// already includes them at no extra API cost -- e.g. Repository.GetSecurityAndAnalysis().
type Repo struct {
	Name         string
	Archived     bool
	AllowForking bool

	// CloneURL is the repo's HTTPS clone URL, used by internal/secrets to
	// clone the repo locally for secret scanning. Never carries a
	// credential -- auth happens separately via GIT_ASKPASS, not an
	// embedded URL token.
	CloneURL string

	// Status strings as GitHub reports them (typically "enabled" or
	// "disabled"), not pre-interpreted -- see CLAUDE.md's "Architecture"
	// section: no policy logic in this layer. Empty if the repo's plan
	// doesn't report the feature at all.
	SecretScanningStatus               string
	SecretScanningPushProtectionStatus string
	AdvancedSecurityStatus             string
	DependabotSecurityUpdatesStatus    string
}

// ListRepos lists every repository in org, across all pages. Unlike the
// per-check collection functions, a 403 here is returned as a plain error
// rather than an Unknown result: without the repo list there is no way to
// enumerate what to check, so this is a hard prerequisite failure, not a
// per-check "couldn't verify" -- see CLAUDE.md's "Auth" section, which
// names branch protection and org Actions policy specifically as the
// checks requiring admin-level read scope.
func (c *Client) ListRepos(ctx context.Context, org string) ([]Repo, error) {
	var all []Repo
	opts := &gogithub.RepositoryListByOrgOptions{
		ListOptions: gogithub.ListOptions{PerPage: 100},
	}
	for {
		repos, resp, err := c.gh.Repositories.ListByOrg(ctx, org, opts)
		if err != nil {
			return nil, fmt.Errorf("list repos for org %s: %w", org, err)
		}
		for _, r := range repos {
			sa := r.GetSecurityAndAnalysis()
			all = append(all, Repo{
				Name:                               r.GetName(),
				Archived:                           r.GetArchived(),
				AllowForking:                       r.GetAllowForking(),
				CloneURL:                           r.GetCloneURL(),
				SecretScanningStatus:               sa.GetSecretScanning().GetStatus(),
				SecretScanningPushProtectionStatus: sa.GetSecretScanningPushProtection().GetStatus(),
				AdvancedSecurityStatus:             sa.GetAdvancedSecurity().GetStatus(),
				DependabotSecurityUpdatesStatus:    sa.GetDependabotSecurityUpdates().GetStatus(),
			})
		}
		if resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}
	return all, nil
}
