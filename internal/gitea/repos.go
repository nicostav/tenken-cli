package gitea

import (
	"context"
	"fmt"
	"net/url"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// giteaRepo mirrors the fields this tool uses from Forgejo's Repository
// schema. AllowForking and the built-in security-feature status fields
// GitHub exposes have no equivalent here at all -- see this package's
// doc comment -- so scm.Repo's corresponding *Known flags are left false
// (the zero value) rather than guessed.
type giteaRepo struct {
	Name     string `json:"name"`
	Archived bool   `json:"archived"`
	CloneURL string `json:"clone_url"`
}

// ListRepos lists every repository in org, across all pages.
func (c *Client) ListRepos(ctx context.Context, org string) ([]scm.Repo, error) {
	var all []scm.Repo
	for page := 1; ; page++ {
		var repos []giteaRepo
		path := fmt.Sprintf("/orgs/%s/repos?page=%d&limit=%d", url.PathEscape(org), page, pageLimit)
		if _, err := c.get(ctx, path, &repos); err != nil {
			return nil, fmt.Errorf("list repos for org %s: %w", org, err)
		}
		for _, r := range repos {
			all = append(all, scm.Repo{
				Name:     r.Name,
				Archived: r.Archived,
				CloneURL: r.CloneURL,
			})
		}
		if len(repos) < pageLimit {
			break
		}
	}
	return all, nil
}

// GetRepo fetches a single repository owner/repo -- the explicit target of
// a single-repo scan, where a 404 (including "not public") is a hard
// failure, not an Unknown result. Works unauthenticated for public repos.
func (c *Client) GetRepo(ctx context.Context, owner, repo string) (*scm.Repo, error) {
	var gr giteaRepo
	path := fmt.Sprintf("/repos/%s/%s", url.PathEscape(owner), url.PathEscape(repo))
	if _, err := c.get(ctx, path, &gr); err != nil {
		return nil, fmt.Errorf("get repo %s/%s: %w", owner, repo, err)
	}
	return &scm.Repo{
		Name:     gr.Name,
		Archived: gr.Archived,
		CloneURL: gr.CloneURL,
	}, nil
}
