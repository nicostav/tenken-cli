package github

import (
	"context"
	"fmt"
	"net/http"
)

// OrgActionsPermissions is the collection layer's view of an organization's
// GitHub Actions permissions policy.
//
// Unknown is true when the API returned 403 (the token lacks the
// admin-level read scope this check requires). Callers must preserve that
// distinction rather than collapsing it into a compliant/non-compliant
// finding -- see CLAUDE.md's "Auth" section.
type OrgActionsPermissions struct {
	EnabledRepositories string `json:"enabled_repositories,omitempty"` // "all", "none", "selected"
	AllowedActions      string `json:"allowed_actions,omitempty"`      // "all", "local_only", "selected"
	Unknown             bool   `json:"unknown"`
}

// GetOrgActionsPermissions fetches the GitHub Actions permissions policy for
// org. On a 403, it returns a result with Unknown=true and a nil error,
// rather than treating insufficient scope as a Go error -- the caller
// records this as an "unknown" policy finding, never as false/compliant.
func (c *Client) GetOrgActionsPermissions(ctx context.Context, org string) (*OrgActionsPermissions, error) {
	perms, resp, err := c.gh.Actions.GetActionsPermissions(ctx, org)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &OrgActionsPermissions{Unknown: true}, nil
		}
		return nil, fmt.Errorf("get org actions permissions for %s: %w", org, err)
	}
	return &OrgActionsPermissions{
		EnabledRepositories: perms.GetEnabledRepositories(),
		AllowedActions:      perms.GetAllowedActions(),
	}, nil
}
