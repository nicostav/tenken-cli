package github

import (
	"context"
	"fmt"

	gogithub "github.com/google/go-github/v90/github"
)

// Repo is the collection layer's minimal view of a repository, used to
// enumerate what per-repo checks (branch protection, etc.) run against.
type Repo struct {
	Name     string
	Archived bool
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
			all = append(all, Repo{Name: r.GetName(), Archived: r.GetArchived()})
		}
		if resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}
	return all, nil
}
