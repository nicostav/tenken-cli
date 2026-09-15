package gitea

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// giteaRunner mirrors the fields this tool uses from Forgejo's ActionRunner
// schema, which -- unlike several other Actions-related settings -- does
// include an explicit ephemeral flag.
type giteaRunner struct {
	Name      string `json:"name"`
	Ephemeral bool   `json:"ephemeral"`
}

// ListOrganizationRunners lists every self-hosted runner registered to org,
// across all pages.
func (c *Client) ListOrganizationRunners(ctx context.Context, org string) (*scm.RunnerList, error) {
	var all []scm.Runner
	for page := 1; ; page++ {
		var runners []giteaRunner
		path := fmt.Sprintf("/orgs/%s/actions/runners?page=%d&limit=%d", url.PathEscape(org), page, pageLimit)
		resp, err := c.get(ctx, path, &runners)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &scm.RunnerList{Unknown: true, UnknownReason: apiErrorMessage(err)}, nil
			}
			return nil, fmt.Errorf("list organization runners for %s: %w", org, err)
		}
		for _, r := range runners {
			all = append(all, scm.Runner{Name: r.Name, Ephemeral: r.Ephemeral})
		}
		if len(runners) < pageLimit {
			break
		}
	}
	return &scm.RunnerList{Runners: all}, nil
}
