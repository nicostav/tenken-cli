package github

import (
	"context"
	"fmt"

	gogithub "github.com/google/go-github/v90/github"

	"github.com/nicostav/tenken-cli/internal/scm"
)

// repoFromAPI maps a go-github Repository onto the collection layer's
// provider-agnostic Repo, shared by ListRepos and GetRepo.
func repoFromAPI(r *gogithub.Repository) scm.Repo {
	sa := r.GetSecurityAndAnalysis()
	return scm.Repo{
		Name:                               r.GetName(),
		Archived:                           r.GetArchived(),
		AllowForking:                       r.GetAllowForking(),
		AllowForkingKnown:                  true,
		CloneURL:                           r.GetCloneURL(),
		SecretScanningStatus:               sa.GetSecretScanning().GetStatus(),
		SecretScanningPushProtectionStatus: sa.GetSecretScanningPushProtection().GetStatus(),
		CodeScanningStatus:                 codeScanningFromSettings(sa),
		DependabotSecurityUpdatesStatus:    sa.GetDependabotSecurityUpdates().GetStatus(),
		SecurityFeaturesKnown:              true,
	}
}

// ListRepos lists every repository in org, across all pages. Unlike the
// per-check collection functions, a 403 here is returned as a plain error
// rather than an Unknown result: without the repo list there is no way to
// enumerate what to check, so this is a hard prerequisite failure, not a
// per-check "couldn't verify" -- see CLAUDE.md's "Auth" section, which
// names branch protection and org Actions policy specifically as the
// checks requiring admin-level read scope.
func (c *Client) ListRepos(ctx context.Context, org string) ([]scm.Repo, error) {
	var all []scm.Repo
	opts := &gogithub.RepositoryListByOrgOptions{
		ListOptions: gogithub.ListOptions{PerPage: 100},
	}
	for {
		repos, resp, err := c.gh.Repositories.ListByOrg(ctx, org, opts)
		if err != nil {
			return nil, fmt.Errorf("list repos for org %s: %w", org, err)
		}
		for _, r := range repos {
			repo := repoFromAPI(r)
			c.enrichSecurityFeatures(ctx, org, &repo)
			all = append(all, repo)
		}
		if resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}
	return all, nil
}

// GetRepo fetches a single repository owner/repo -- the explicit target of
// a single-repo scan, where a 404 (including "not public") is a hard
// failure, not an Unknown result. Works unauthenticated for public repos.
func (c *Client) GetRepo(ctx context.Context, owner, repo string) (*scm.Repo, error) {
	r, _, err := c.gh.Repositories.Get(ctx, owner, repo)
	if err != nil {
		return nil, fmt.Errorf("get repo %s/%s: %w", owner, repo, err)
	}
	out := repoFromAPI(r)
	c.enrichSecurityFeatures(ctx, owner, &out)
	return &out, nil
}
