package gitea

import (
	"context"
	"fmt"
)

// giteaVersion is the shape of GET /version's response.
type giteaVersion struct {
	Version string `json:"version"`
}

// Validate confirms baseURL actually looks like a Gitea/Forgejo API before
// a full audit runs against it -- called once, right after the client is
// built, per scm.Validator. Provider selection for a self-hosted host is
// inferred from the URL alone (anything that isn't github.com), so a
// wrong inference (e.g. the host is actually GitHub Enterprise Server,
// which this tool doesn't support) should fail fast with a clear message
// here rather than surfacing as a confusing per-check JSON-decode error
// partway through the real audit.
func (c *Client) Validate(ctx context.Context) error {
	var v giteaVersion
	if _, err := c.get(ctx, "/version", &v); err != nil {
		return fmt.Errorf("does not look like a Gitea/Forgejo API: %w", err)
	}
	if v.Version == "" {
		return fmt.Errorf("does not look like a Gitea/Forgejo API: /version response had no version field")
	}
	return nil
}
