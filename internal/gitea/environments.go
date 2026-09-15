package gitea

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// ListEnvironments always reports NotApplicable: Forgejo has no
// deployment-environment concept at all -- see this package's doc
// comment. It still fetches the repo first, so a repo this token can't
// actually see surfaces as Unknown/an error rather than a silently-masked
// "not applicable".
func (c *Client) ListEnvironments(ctx context.Context, owner, repo string) (*scm.EnvironmentList, error) {
	resp, err := c.get(ctx, fmt.Sprintf("/repos/%s/%s", url.PathEscape(owner), url.PathEscape(repo)), nil)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &scm.EnvironmentList{Unknown: true, UnknownReason: apiErrorMessage(err)}, nil
		}
		return nil, fmt.Errorf("get repo %s/%s: %w", owner, repo, err)
	}
	return &scm.EnvironmentList{
		NotApplicable:       true,
		NotApplicableReason: "Forgejo/Gitea has no deployment environments concept",
	}, nil
}
