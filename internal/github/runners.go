package github

import (
	"context"
	"fmt"
	"net/http"

	gogithub "github.com/google/go-github/v90/github"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// ListOrganizationRunners lists every self-hosted runner registered to org,
// across all pages.
func (c *Client) ListOrganizationRunners(ctx context.Context, org string) (*scm.RunnerList, error) {
	var all []scm.Runner
	opts := &gogithub.ListRunnersOptions{ListOptions: gogithub.ListOptions{PerPage: 100}}
	for {
		runners, resp, err := c.gh.Actions.ListOrganizationRunners(ctx, org, opts)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &scm.RunnerList{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
			}
			return nil, fmt.Errorf("list organization runners for %s: %w", org, err)
		}
		for _, r := range runners.Runners {
			all = append(all, scm.Runner{Name: r.GetName(), Ephemeral: r.GetEphemeral()})
		}
		if resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}
	return &scm.RunnerList{Runners: all}, nil
}
