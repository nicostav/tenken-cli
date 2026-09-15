package github

import (
	"context"
	"fmt"
	"net/http"

	gogithub "github.com/google/go-github/v90/github"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// ListRepoSecretAndVariableNames lists the names (never values) of every
// Actions secret and variable defined on owner/repo, across all pages.
func (c *Client) ListRepoSecretAndVariableNames(ctx context.Context, owner, repo string) (*scm.SecretNames, error) {
	var names []string

	sOpts := &gogithub.ListOptions{PerPage: 100}
	for {
		secrets, resp, err := c.gh.Actions.ListRepoSecrets(ctx, owner, repo, sOpts)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &scm.SecretNames{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
			}
			return nil, fmt.Errorf("list repo secrets for %s/%s: %w", owner, repo, err)
		}
		for _, s := range secrets.Secrets {
			names = append(names, s.Name)
		}
		if resp.NextPage == 0 {
			break
		}
		sOpts.Page = resp.NextPage
	}

	vOpts := &gogithub.ListOptions{PerPage: 100}
	for {
		vars, resp, err := c.gh.Actions.ListRepoVariables(ctx, owner, repo, vOpts)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &scm.SecretNames{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
			}
			return nil, fmt.Errorf("list repo variables for %s/%s: %w", owner, repo, err)
		}
		for _, v := range vars.Variables {
			names = append(names, v.Name)
		}
		if resp.NextPage == 0 {
			break
		}
		vOpts.Page = resp.NextPage
	}

	return &scm.SecretNames{Names: names}, nil
}
