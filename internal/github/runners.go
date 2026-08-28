package github

import (
	"context"
	"fmt"
	"net/http"

	gogithub "github.com/google/go-github/v90/github"
)

// Runner is the collection layer's view of one self-hosted Actions runner.
type Runner struct {
	Name      string
	Ephemeral bool
}

// RunnerList is the collection layer's view of an org's self-hosted
// runners. Unknown is true only on a 403 -- see CLAUDE.md's "Auth" section.
type RunnerList struct {
	Runners       []Runner
	Unknown       bool
	UnknownReason string
}

// ListOrganizationRunners lists every self-hosted runner registered to org,
// across all pages.
func (c *Client) ListOrganizationRunners(ctx context.Context, org string) (*RunnerList, error) {
	var all []Runner
	opts := &gogithub.ListRunnersOptions{ListOptions: gogithub.ListOptions{PerPage: 100}}
	for {
		runners, resp, err := c.gh.Actions.ListOrganizationRunners(ctx, org, opts)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &RunnerList{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
			}
			return nil, fmt.Errorf("list organization runners for %s: %w", org, err)
		}
		for _, r := range runners.Runners {
			all = append(all, Runner{Name: r.GetName(), Ephemeral: r.GetEphemeral()})
		}
		if resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}
	return &RunnerList{Runners: all}, nil
}
