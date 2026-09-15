package gitea

import "context"

// TokenExpiration always reports checkable=false: Forgejo/Gitea's access
// token object has no expiration field, and there is no endpoint to
// introspect the specific token in use -- see this package's doc comment.
// No network call is made; there is nothing an API round-trip could tell
// this tool that it doesn't already know structurally.
func (c *Client) TokenExpiration(ctx context.Context) (expiration string, checkable bool, err error) {
	return "", false, nil
}
