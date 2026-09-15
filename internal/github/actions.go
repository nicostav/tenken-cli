package github

import (
	"context"
	"fmt"
	"net/http"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// GetOrgActionsPermissions fetches the GitHub Actions permissions policy for
// org. On a 403, it returns a result with Unknown=true and a nil error,
// rather than treating insufficient scope as a Go error -- the caller
// records this as an "unknown" policy finding, never as false/compliant.
func (c *Client) GetOrgActionsPermissions(ctx context.Context, org string) (*scm.OrgActionsPermissions, error) {
	perms, resp, err := c.gh.Actions.GetActionsPermissions(ctx, org)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &scm.OrgActionsPermissions{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
		}
		return nil, fmt.Errorf("get org actions permissions for %s: %w", org, err)
	}
	return &scm.OrgActionsPermissions{
		EnabledRepositories: perms.GetEnabledRepositories(),
		AllowedActions:      perms.GetAllowedActions(),
	}, nil
}
