package github

import (
	"context"
	"fmt"
	"net/http"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// codeownersPaths are the locations GitHub itself checks for a CODEOWNERS
// file, in the order GitHub documents:
// https://docs.github.com/articles/about-code-owners
var codeownersPaths = []string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"}

// HasCodeownersFile checks owner/repo for a CODEOWNERS file at any location
// GitHub recognizes.
func (c *Client) HasCodeownersFile(ctx context.Context, owner, repo string) (*scm.CodeownersCheck, error) {
	for _, path := range codeownersPaths {
		_, _, resp, err := c.gh.Repositories.GetContents(ctx, owner, repo, path, nil)
		if err == nil {
			return &scm.CodeownersCheck{Exists: true}, nil
		}
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			continue
		}
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &scm.CodeownersCheck{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
		}
		return nil, fmt.Errorf("get contents %s for %s/%s: %w", path, owner, repo, err)
	}
	return &scm.CodeownersCheck{Exists: false}, nil
}

// GetDefaultWorkflowPermissions fetches owner/repo's default Actions
// workflow token permissions.
func (c *Client) GetDefaultWorkflowPermissions(ctx context.Context, owner, repo string) (*scm.WorkflowPermissions, error) {
	perms, resp, err := c.gh.Repositories.GetDefaultWorkflowPermissions(ctx, owner, repo)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &scm.WorkflowPermissions{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
		}
		return nil, fmt.Errorf("get default workflow permissions for %s/%s: %w", owner, repo, err)
	}
	return &scm.WorkflowPermissions{Default: perms.GetDefaultWorkflowPermissions()}, nil
}
