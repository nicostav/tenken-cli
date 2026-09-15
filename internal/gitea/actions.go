package gitea

import (
	"context"
	"fmt"
	"net/http"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// GetOrgActionsPermissions always reports NotApplicable: Forgejo has no
// org-wide Actions permissions policy -- Actions is enabled/disabled per
// repo, with no "allowed_actions" equivalent -- see this package's doc
// comment.
func (c *Client) GetOrgActionsPermissions(ctx context.Context, org string) (*scm.OrgActionsPermissions, error) {
	resp, err := c.checkOrgAccess(ctx, org)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &scm.OrgActionsPermissions{Unknown: true, UnknownReason: apiErrorMessage(err)}, nil
		}
		return nil, fmt.Errorf("get org actions permissions for %s: %w", org, err)
	}
	return &scm.OrgActionsPermissions{
		NotApplicable:       true,
		NotApplicableReason: "Forgejo/Gitea has no org-wide Actions permissions policy; Actions is enabled per repo",
	}, nil
}
