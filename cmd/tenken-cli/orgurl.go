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
// "https://git.example.com/acme") into its provider, API base, and org
// name.
//
// The org name is always the URL's last path segment. Anything before it
// is ignored for API-base purposes rather than treated as a reverse-proxy
// mount path: Gitea/Forgejo's own web UI uses multi-segment URLs for an
// org's own pages (e.g. "https://git.example.com/org/acme" is that
// platform's org-dashboard route, not "acme" mounted under "/org") --
// confirmed against a live Forgejo instance, which serves its REST API at
// its domain root ("/api/v1") regardless of which of its own multi-segment
// page URLs was pasted. A previous version of this function preserved
// every leading segment as part of the API base, on the unverified
// assumption that it must be a reverse-proxy subpath; that broke exactly
// this case, since "org" here is Forgejo's own routing, not a mount path.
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
	u, provider, apiBaseURL, err := parseProviderAndBase(rawURL, providerOverride)
	if err != nil {
		return parsedOrgURL{}, err
	}

	trimmed := strings.Trim(u.Path, "/")
	if trimmed == "" {
		return parsedOrgURL{}, fmt.Errorf("org URL must include the organization/owner name, e.g. %s://%s/my-org", u.Scheme, u.Host)
	}
	segments := strings.Split(trimmed, "/")
	orgName := segments[len(segments)-1]

	return parsedOrgURL{Provider: provider, APIBaseURL: apiBaseURL, OrgName: orgName}, nil
}

// parsedRepoURL is what the rest of the program needs out of a --repo-url
// value: which provider it points at, that provider's API base (only
// meaningful for Gitea/Forgejo -- GitHub always uses api.github.com), and
// the owner and repo name to audit.
type parsedRepoURL struct {
	Provider   scm.Provider
	APIBaseURL string
	Owner      string
	Repo       string
}

// parseRepoURL parses rawURL (e.g. "https://github.com/acme/api" or
// "https://git.example.com/acme/api") into its provider, API base, owner,
// and repo name. Unlike an org URL, a repo URL always has exactly two
// path segments (<owner>/<repo>) on both GitHub and Gitea/Forgejo -- any
// other segment count is rejected rather than guessed at, since e.g.
// Forgejo's own multi-segment page URLs (see parseOrgURL's doc comment)
// are not repo URLs.
func parseRepoURL(rawURL string, providerOverride scm.Provider) (parsedRepoURL, error) {
	u, provider, apiBaseURL, err := parseProviderAndBase(rawURL, providerOverride)
	if err != nil {
		return parsedRepoURL{}, err
	}

	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segments) != 2 || segments[0] == "" || segments[1] == "" {
		return parsedRepoURL{}, fmt.Errorf("repo URL must have exactly two path segments (<owner>/<repo>), e.g. %s://%s/my-org/my-repo", u.Scheme, u.Host)
	}

	return parsedRepoURL{Provider: provider, APIBaseURL: apiBaseURL, Owner: segments[0], Repo: segments[1]}, nil
}

// parseProviderAndBase validates that rawURL is a full URL with scheme and
// host, infers the provider from its host (unless providerOverride is
// non-empty -- see parseOrgURL's doc comment for why that inference can be
// wrong and --provider exists), and computes the provider's API base (only
// meaningful for Gitea/Forgejo; empty for GitHub, which always uses
// api.github.com). Shared by parseOrgURL and parseRepoURL.
func parseProviderAndBase(rawURL string, providerOverride scm.Provider) (*url.URL, scm.Provider, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", "", fmt.Errorf("parse URL: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, "", "", fmt.Errorf("URL must be a full URL including scheme and host, e.g. https://github.com/my-org")
	}

	provider := providerOverride
	if provider == "" {
		if u.Host == "github.com" {
			provider = scm.ProviderGitHub
		} else {
			provider = scm.ProviderGitea
		}
	}

	apiBaseURL := ""
	if provider == scm.ProviderGitea {
		apiBaseURL = u.Scheme + "://" + u.Host + "/api/v1"
	}
	return u, provider, apiBaseURL, nil
}
