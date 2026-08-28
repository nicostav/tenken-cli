package github

import (
	"context"
	"fmt"
	"net/http"
)

// codeownersPaths are the locations GitHub itself checks for a CODEOWNERS
// file, in the order GitHub documents:
// https://docs.github.com/articles/about-code-owners
var codeownersPaths = []string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"}

// CodeownersCheck is the collection layer's view of whether a repo has a
// CODEOWNERS file. Unknown is true only on a 403; Exists=false after
// checking every location GitHub recognizes is a genuinely verified
// result, not Unknown.
type CodeownersCheck struct {
	Exists        bool
	Unknown       bool
	UnknownReason string
}

// HasCodeownersFile checks owner/repo for a CODEOWNERS file at any location
// GitHub recognizes.
func (c *Client) HasCodeownersFile(ctx context.Context, owner, repo string) (*CodeownersCheck, error) {
	for _, path := range codeownersPaths {
		_, _, resp, err := c.gh.Repositories.GetContents(ctx, owner, repo, path, nil)
		if err == nil {
			return &CodeownersCheck{Exists: true}, nil
		}
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			continue
		}
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &CodeownersCheck{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
		}
		return nil, fmt.Errorf("get contents %s for %s/%s: %w", path, owner, repo, err)
	}
	return &CodeownersCheck{Exists: false}, nil
}

// WorkflowPermissions is the collection layer's view of a repo's default
// GITHUB_TOKEN permissions for Actions workflows (e.g. "read" or "write").
type WorkflowPermissions struct {
	Default       string
	Unknown       bool
	UnknownReason string
}

// GetDefaultWorkflowPermissions fetches owner/repo's default Actions
// workflow token permissions.
func (c *Client) GetDefaultWorkflowPermissions(ctx context.Context, owner, repo string) (*WorkflowPermissions, error) {
	perms, resp, err := c.gh.Repositories.GetDefaultWorkflowPermissions(ctx, owner, repo)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &WorkflowPermissions{Unknown: true, UnknownReason: forbiddenReason(err)}, nil
		}
		return nil, fmt.Errorf("get default workflow permissions for %s/%s: %w", owner, repo, err)
	}
	return &WorkflowPermissions{Default: perms.GetDefaultWorkflowPermissions()}, nil
}
