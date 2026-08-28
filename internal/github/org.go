package github

import (
	"context"
	"fmt"
	"net/http"

	gogithub "github.com/google/go-github/v90/github"
)

// OrgSettings is the collection layer's view of org-wide member/repo
// permission settings.
type OrgSettings struct {
	// DefaultRepositoryPermission is GitHub's default_repository_settings
	// field (the name GitHub's API actually returns on GET for this value
	// -- go-github's DefaultRepoPermission field is write-only, used only
	// by the Edit call, and is always empty on a Get response).
	DefaultRepositoryPermission string
	TwoFactorRequirementEnabled bool
	Unknown                     bool
	UnknownReason               string
}

// GetOrgSettings fetches org-wide member/repo permission settings.
func (c *Client) GetOrgSettings(ctx context.Context, org string) (*OrgSettings, error) {
	o, resp, err := c.gh.Organizations.Get(ctx, org)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &OrgSettings{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
		}
		return nil, fmt.Errorf("get org settings for %s: %w", org, err)
	}
	return &OrgSettings{
		DefaultRepositoryPermission: o.GetDefaultRepoSettings(),
		TwoFactorRequirementEnabled: o.GetTwoFactorRequirementEnabled(),
	}, nil
}

// OutsideCollaborators is the collection layer's view of an org's outside
// collaborator count.
type OutsideCollaborators struct {
	Count         int
	Unknown       bool
	UnknownReason string
}

// ListOutsideCollaborators counts org's outside collaborators, across all
// pages. This endpoint only works for an organization owner -- a 403 here
// most likely means the token's owner isn't one, not a missing permission
// category.
func (c *Client) ListOutsideCollaborators(ctx context.Context, org string) (*OutsideCollaborators, error) {
	count := 0
	opts := &gogithub.ListOutsideCollaboratorsOptions{ListOptions: gogithub.ListOptions{PerPage: 100}}
	for {
		users, resp, err := c.gh.Organizations.ListOutsideCollaborators(ctx, org, opts)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				return &OutsideCollaborators{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
			}
			return nil, fmt.Errorf("list outside collaborators for %s: %w", org, err)
		}
		count += len(users)
		if resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}
	return &OutsideCollaborators{Count: count}, nil
}
