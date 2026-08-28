package github

import (
	"errors"

	gogithub "github.com/google/go-github/v90/github"
)

// forbiddenReason extracts GitHub's own explanation for a 403 from err's
// response body, e.g. "Upgrade to GitHub Pro or make this repository
// public to enable this feature." A 403 on an admin-only endpoint is not
// always an insufficient-token-scope problem -- it can also be a plan/
// feature-gating restriction (e.g. branch protection on a private repo
// without GitHub Pro/Team/Enterprise) that no token permission fixes.
// Surfacing GitHub's real message, rather than a hardcoded scope-related
// guess, avoids sending an engagement down the wrong troubleshooting path.
func forbiddenReason(err error) string {
	var ghErr *gogithub.ErrorResponse
	if errors.As(err, &ghErr) && ghErr.Message != "" {
		return ghErr.Message
	}
	return "insufficient token scope or feature not available (403)"
}
