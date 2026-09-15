package github

import (
	"context"
	"fmt"
)

// tokenExpirationHeader is the response header GitHub sets to a PAT's
// expiration timestamp. A token created without an expiration omits it
// entirely -- that absence is the only signal available to warn on, since
// expiration is a property of the token itself and can't otherwise be
// queried or enforced by this tool. See CLAUDE.md's "Auth" section.
const tokenExpirationHeader = "GitHub-Authentication-Token-Expiration"

// TokenExpiration makes a minimal authenticated call (GET /rate_limit, which
// works regardless of scope) and returns the value of the token-expiration
// response header, or "" if the token has no expiration set. Always
// checkable=true: GitHub's API always exposes this header on an
// authenticated response.
func (c *Client) TokenExpiration(ctx context.Context) (expiration string, checkable bool, err error) {
	_, resp, err := c.gh.RateLimit.Get(ctx)
	if err != nil {
		return "", true, fmt.Errorf("check token expiration: %w", err)
	}
	return resp.Header.Get(tokenExpirationHeader), true, nil
}
