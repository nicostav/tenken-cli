package main

import (
	"fmt"
	"net/url"
	"strings"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// parsedOrgURL is what the rest of the program needs out of a --org-url
// value: which provider it points at, that provider's API base (only
// meaningful for Gitea/Forgejo -- GitHub always uses api.github.com), and
// the org/owner name to audit.
type parsedOrgURL struct {
	Provider   scm.Provider
	APIBaseURL string
	OrgName    string
}

// parseOrgURL parses rawURL (e.g. "https://github.com/acme" or
// "https://git.example.com/acme", the latter possibly under a base path
// like "https://tools.example.com/git/acme") into its provider, API base,
// and org name.
//
// providerOverride, if non-empty, forces Provider instead of inferring it
// from rawURL's host -- see cmd/tenken-cli's --provider flag.
//
// Provider inference is a plain host check: "github.com" is GitHub,
// anything else is assumed to be Gitea/Forgejo, since those are the only
// two providers this tool supports today. That assumption breaks the
// moment a third self-hosted provider (e.g. GitHub Enterprise Server) is
// ever added -- which is exactly why --provider exists as an escape
// hatch, and why main.go calls scm.Validator.Validate right after
// building the client: a wrong inference should fail fast with a clear
// message, not surface as a confusing per-check error deep into the
// audit.
func parseOrgURL(rawURL string, providerOverride scm.Provider) (parsedOrgURL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return parsedOrgURL{}, fmt.Errorf("parse org URL: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return parsedOrgURL{}, fmt.Errorf("org URL must be a full URL including scheme and host, e.g. https://github.com/my-org")
	}

	trimmed := strings.Trim(u.Path, "/")
	if trimmed == "" {
		return parsedOrgURL{}, fmt.Errorf("org URL must include the organization/owner name, e.g. %s://%s/my-org", u.Scheme, u.Host)
	}
	segments := strings.Split(trimmed, "/")
	orgName := segments[len(segments)-1]
	basePath := strings.Join(segments[:len(segments)-1], "/")

	provider := providerOverride
	if provider == "" {
		if u.Host == "github.com" {
			provider = scm.ProviderGitHub
		} else {
			provider = scm.ProviderGitea
		}
	}

	result := parsedOrgURL{Provider: provider, OrgName: orgName}
	if provider == scm.ProviderGitea {
		apiBase := u.Scheme + "://" + u.Host
		if basePath != "" {
			apiBase += "/" + basePath
		}
		result.APIBaseURL = apiBase + "/api/v1"
	}
	return result, nil
}
