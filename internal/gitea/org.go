package gitea

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// checkOrgAccess makes a minimal, cheap call to confirm org exists and
// this token can read it, without decoding a response body -- shared by
// every org-level check below that reports NotApplicable, so a bad org
// name or an unauthorized token surfaces as Unknown/an error instead of
// being silently masked as "not applicable".
func (c *Client) checkOrgAccess(ctx context.Context, org string) (*http.Response, error) {
	return c.get(ctx, "/orgs/"+url.PathEscape(org), nil)
}

// GetOrgSettings always reports NotApplicable: Forgejo's Organization
// object has neither a default-repository-permission nor a
// two-factor-enforcement field -- see this package's doc comment.
func (c *Client) GetOrgSettings(ctx context.Context, org string) (*scm.OrgSettings, error) {
	resp, err := c.checkOrgAccess(ctx, org)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &scm.OrgSettings{Unknown: true, UnknownReason: apiErrorMessage(err)}, nil
		}
		return nil, fmt.Errorf("get org settings for %s: %w", org, err)
	}
	return &scm.OrgSettings{
		NotApplicable:       true,
		NotApplicableReason: "Forgejo/Gitea has no org-level default repository permission or two-factor-enforcement setting",
	}, nil
}

// ListOutsideCollaborators always reports NotApplicable: Forgejo's
// collaborator model is per-repo, with no aggregate org-wide endpoint --
// see this package's doc comment.
func (c *Client) ListOutsideCollaborators(ctx context.Context, org string) (*scm.OutsideCollaborators, error) {
	resp, err := c.checkOrgAccess(ctx, org)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &scm.OutsideCollaborators{Unknown: true, UnknownReason: apiErrorMessage(err)}, nil
		}
		return nil, fmt.Errorf("list outside collaborators for %s: %w", org, err)
	}
	return &scm.OutsideCollaborators{
		NotApplicable:       true,
		NotApplicableReason: "Forgejo/Gitea has no org-wide outside-collaborator count; collaborators are tracked per repo",
	}, nil
}
