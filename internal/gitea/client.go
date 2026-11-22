package gitea

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// pageLimit is the page size used for every paginated list call. Gitea/
// Forgejo's own default is smaller; requesting the max in one page keeps
// the request count down for orgs with many repos/branches/secrets.
const pageLimit = 50

// Client is the collection layer's Gitea/Forgejo API client, implementing
// scm.Client -- see this package's doc comment for what it can and can't
// answer.
type Client struct {
	// baseURL is the API root, e.g. "https://git.example.com/api/v1", with
	// no trailing slash.
	baseURL string
	token   string
	hc      *http.Client
}

var _ scm.Client = (*Client)(nil)

// NewClient builds a Client authenticated with token against apiBaseURL
// (the instance's API root, e.g. "https://git.example.com/api/v1"). An
// empty token builds an unauthenticated client (no Authorization header on
// any request), which can only read public resources -- that is the
// anonymous single-public-repo scan mode; callers wrap the result in
// scm.Anonymous so auth-gated checks report Unknown rather than misreading
// anonymous 404s (see internal/scm/anonymous.go).
func NewClient(apiBaseURL, token string) (*Client, error) {
	if apiBaseURL == "" {
		return nil, fmt.Errorf("gitea api base URL is empty")
	}
	return &Client{
		baseURL: strings.TrimRight(apiBaseURL, "/"),
		token:   token,
		hc:      &http.Client{Timeout: 30 * time.Second},
	}, nil
}

// apiError carries a Gitea/Forgejo error response's status and message, so
// callers can distinguish a 403 (record as Unknown, per CLAUDE.md's "Auth"
// section) from a 404 (a genuinely verified "doesn't exist") from any
// other failure, and so an Unknown/error's detail reflects the provider's
// actual explanation.
type apiError struct {
	StatusCode int
	Message    string
}

func (e *apiError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("gitea api: %s (status %d)", e.Message, e.StatusCode)
	}
	return fmt.Sprintf("gitea api: unexpected status %d", e.StatusCode)
}

// giteaErrorBody is the shape Gitea/Forgejo error responses use:
// {"message": "...", "url": "..."}.
type giteaErrorBody struct {
	Message string `json:"message"`
}

// get issues an authenticated GET against baseURL+path and, on a 2xx
// response, decodes the JSON body into out (skipped entirely if out is
// nil -- used by callers that only care about the status code, e.g. a
// file-existence check). On a non-2xx response it returns the raw
// *http.Response (so callers can inspect StatusCode, mirroring
// internal/github's resp.StatusCode==http.StatusForbidden pattern) and a
// non-nil *apiError.
func (c *Client) get(ctx context.Context, path string, out any) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("build request for %s: %w", path, err)
	}
	// Empty token means an anonymous run (public resources only) -- the
	// header is omitted entirely rather than sent empty. See NewClient.
	if c.token != "" {
		req.Header.Set("Authorization", "token "+c.token)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp, fmt.Errorf("read response body from %s: %w", path, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var eb giteaErrorBody
		_ = json.Unmarshal(body, &eb) // best-effort; leave Message empty on a non-JSON body
		return resp, &apiError{StatusCode: resp.StatusCode, Message: eb.Message}
	}

	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return resp, fmt.Errorf("decode response from %s: %w", path, err)
		}
	}
	return resp, nil
}

// apiErrorMessage extracts the provider's own explanation from err, for an
// Unknown finding's detail -- falls back to err's own message if err
// isn't an *apiError (shouldn't happen for a caller that already checked
// resp.StatusCode, but keeps this safe if it's ever called otherwise).
func apiErrorMessage(err error) string {
	if ae, ok := err.(*apiError); ok && ae.Message != "" {
		return ae.Message
	}
	return err.Error()
}
