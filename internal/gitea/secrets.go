package gitea

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// giteaNamedItem covers both Forgejo's Secret and ActionVariable schemas
// for this tool's purposes -- both carry only a "name" field it cares
// about, never a value, per CLAUDE.md's "Auth" section.
type giteaNamedItem struct {
	Name string `json:"name"`
}

// ListRepoSecretAndVariableNames lists the names (never values) of every
// Actions secret and variable defined on owner/repo, across all pages.
func (c *Client) ListRepoSecretAndVariableNames(ctx context.Context, owner, repo string) (*scm.SecretNames, error) {
	var names []string

	for page := 1; ; page++ {
		var secrets []giteaNamedItem
		path := fmt.Sprintf("/repos/%s/%s/actions/secrets?page=%d&limit=%d",
			url.PathEscape(owner), url.PathEscape(repo), page, pageLimit)
		resp, err := c.get(ctx, path, &secrets)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &scm.SecretNames{Unknown: true, UnknownReason: apiErrorMessage(err)}, nil
			}
			return nil, fmt.Errorf("list repo secrets for %s/%s: %w", owner, repo, err)
		}
		for _, s := range secrets {
			names = append(names, s.Name)
		}
		if len(secrets) < pageLimit {
			break
		}
	}

	for page := 1; ; page++ {
		var vars []giteaNamedItem
		path := fmt.Sprintf("/repos/%s/%s/actions/variables?page=%d&limit=%d",
			url.PathEscape(owner), url.PathEscape(repo), page, pageLimit)
		resp, err := c.get(ctx, path, &vars)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &scm.SecretNames{Unknown: true, UnknownReason: apiErrorMessage(err)}, nil
			}
			return nil, fmt.Errorf("list repo variables for %s/%s: %w", owner, repo, err)
		}
		for _, v := range vars {
			names = append(names, v.Name)
		}
		if len(vars) < pageLimit {
			break
		}
	}

	return &scm.SecretNames{Names: names}, nil
}
