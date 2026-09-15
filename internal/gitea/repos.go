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
