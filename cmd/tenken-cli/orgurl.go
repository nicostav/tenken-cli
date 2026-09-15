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
		result.APIBaseURL = u.Scheme + "://" + u.Host + "/api/v1"
	}
	return result, nil
}
