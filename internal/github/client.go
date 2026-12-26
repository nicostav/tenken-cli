// Package github implements scm.Client by wrapping google/go-github REST
// calls. It holds no policy logic and does no output formatting -- see
// CLAUDE.md's "Architecture" section.
package github

import (
	"fmt"

	gogithub "github.com/google/go-github/v90/github"

	"github.com/nicostav/tenken-cli/internal/scm"
)

// Client is the collection layer's GitHub API client, implementing
// scm.Client.
type Client struct {
	gh *gogithub.Client
	// authed is false for the anonymous client, which skips the extra
	// per-repo security-feature calls: they all need a token, and an
	// unauthenticated client has only 60 requests/hour.
	authed bool
}

var _ scm.Client = (*Client)(nil)

// NewClient builds a Client authenticated with token. An empty token
// builds an unauthenticated client instead, which can only read public
// resources -- that is the anonymous single-public-repo scan mode; callers
// wrap the result in scm.Anonymous so auth-gated checks report Unknown
// rather than misreading anonymous 404s (see internal/scm/anonymous.go).
func NewClient(token string) (*Client, error) {
	var opts []gogithub.ClientOptionsFunc
	if token != "" {
		opts = append(opts, gogithub.WithAuthToken(token))
	}
	gh, err := gogithub.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("build github client: %w", err)
	}
	return &Client{gh: gh, authed: token != ""}, nil
}
