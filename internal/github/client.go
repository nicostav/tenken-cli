// Package github wraps google/go-github REST calls and returns plain Go
// structs. It holds no policy logic and does no output formatting -- see
// CLAUDE.md's "Architecture" section.
package github

import (
	"fmt"

	gogithub "github.com/google/go-github/v90/github"
)

// Client is the collection layer's GitHub API client.
type Client struct {
	gh *gogithub.Client
}

// NewClient builds a Client authenticated with token.
func NewClient(token string) (*Client, error) {
	gh, err := gogithub.NewClient(gogithub.WithAuthToken(token))
	if err != nil {
		return nil, fmt.Errorf("build github client: %w", err)
	}
	return &Client{gh: gh}, nil
}
