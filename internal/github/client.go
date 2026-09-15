// Package github implements scm.Client by wrapping google/go-github REST
// calls. It holds no policy logic and does no output formatting -- see
// CLAUDE.md's "Architecture" section.
package github

import (
	"fmt"

	gogithub "github.com/google/go-github/v90/github"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// Client is the collection layer's GitHub API client, implementing
// scm.Client.
type Client struct {
	gh *gogithub.Client
}

var _ scm.Client = (*Client)(nil)

// NewClient builds a Client authenticated with token.
func NewClient(token string) (*Client, error) {
	gh, err := gogithub.NewClient(gogithub.WithAuthToken(token))
	if err != nil {
		return nil, fmt.Errorf("build github client: %w", err)
	}
	return &Client{gh: gh}, nil
}
