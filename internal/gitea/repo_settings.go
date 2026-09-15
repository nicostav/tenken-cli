package gitea

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// codeownersPaths are the locations checked for a CODEOWNERS file, same
// set and order as internal/github -- Forgejo (like GitHub) looks in
// these locations for CODEOWNERS-driven review assignment.
var codeownersPaths = []string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"}

// escapeFilePath percent-encodes each segment of a repo-relative file path
// individually, preserving "/" as the path separator -- url.PathEscape
// alone would encode "/" itself, breaking a nested path like
// ".github/CODEOWNERS".
func escapeFilePath(p string) string {
	parts := strings.Split(p, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

// HasCodeownersFile checks owner/repo for a CODEOWNERS file at any location
// Forgejo/GitHub recognize.
func (c *Client) HasCodeownersFile(ctx context.Context, owner, repo string) (*scm.CodeownersCheck, error) {
	for _, path := range codeownersPaths {
		apiPath := fmt.Sprintf("/repos/%s/%s/contents/%s", url.PathEscape(owner), url.PathEscape(repo), escapeFilePath(path))
		resp, err := c.get(ctx, apiPath, nil)
		if err == nil {
			return &scm.CodeownersCheck{Exists: true}, nil
		}
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			continue
		}
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &scm.CodeownersCheck{Unknown: true, UnknownReason: apiErrorMessage(err)}, nil
		}
		return nil, fmt.Errorf("get contents %s for %s/%s: %w", path, owner, repo, err)
	}
	return &scm.CodeownersCheck{Exists: false}, nil
}

// GetDefaultWorkflowPermissions always reports NotApplicable: Forgejo
// exposes no per-repo (or org) setting for the default token permissions
// Actions workflows run with -- see this package's doc comment. It still
// fetches the repo first, so a repo this token can't actually see
// surfaces as Unknown/an error rather than a silently-masked
// "not applicable".
func (c *Client) GetDefaultWorkflowPermissions(ctx context.Context, owner, repo string) (*scm.WorkflowPermissions, error) {
	resp, err := c.get(ctx, fmt.Sprintf("/repos/%s/%s", url.PathEscape(owner), url.PathEscape(repo)), nil)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return &scm.WorkflowPermissions{Unknown: true, UnknownReason: apiErrorMessage(err)}, nil
		}
		return nil, fmt.Errorf("get repo %s/%s: %w", owner, repo, err)
	}
	return &scm.WorkflowPermissions{
		NotApplicable:       true,
		NotApplicableReason: "Forgejo/Gitea has no per-repo or org setting for Actions workflows' default token permissions",
	}, nil
}
