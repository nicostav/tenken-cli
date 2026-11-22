package main

import (
	"testing"

	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

func TestParseOrgURL(t *testing.T) {
	tests := []struct {
		name             string
		rawURL           string
		providerOverride scm.Provider
		want             parsedOrgURL
		wantErr          bool
	}{
		{
			name:   "github.com is inferred as github with no api base",
			rawURL: "https://github.com/acme",
			want:   parsedOrgURL{Provider: scm.ProviderGitHub, OrgName: "acme"},
		},
		{
			name:   "self-hosted host is inferred as gitea with an api base at the domain root",
			rawURL: "https://git.example.com/acme",
			want:   parsedOrgURL{Provider: scm.ProviderGitea, OrgName: "acme", APIBaseURL: "https://git.example.com/api/v1"},
		},
		{
			// Regression: Forgejo serves an org's dashboard at
			// "/org/<name>" (its own routing, e.g. copied from a live
			// git.disroot.org org page), not "<name>" mounted under a
			// reverse-proxy "/org" subpath -- the API root stays at the
			// domain root either way.
			name:   "extra leading path segments from a provider's own URL scheme (e.g. Forgejo's /org/<name> page) don't affect the api base",
			rawURL: "https://git.example.com/org/acme",
			want:   parsedOrgURL{Provider: scm.ProviderGitea, OrgName: "acme", APIBaseURL: "https://git.example.com/api/v1"},
		},
		{
			name:   "trailing slash is tolerated",
			rawURL: "https://git.example.com/acme/",
			want:   parsedOrgURL{Provider: scm.ProviderGitea, OrgName: "acme", APIBaseURL: "https://git.example.com/api/v1"},
		},
		{
			name:             "explicit provider override wins over host inference",
			rawURL:           "https://github.company.internal/acme",
			providerOverride: scm.ProviderGitea,
			want:             parsedOrgURL{Provider: scm.ProviderGitea, OrgName: "acme", APIBaseURL: "https://github.company.internal/api/v1"},
		},
		{
			name:    "missing scheme is rejected",
			rawURL:  "github.com/acme",
			wantErr: true,
		},
		{
			name:    "missing org name is rejected",
			rawURL:  "https://github.com",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseOrgURL(tt.rawURL, tt.providerOverride)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("got %+v, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseRepoURL(t *testing.T) {
	tests := []struct {
		name             string
		rawURL           string
		providerOverride scm.Provider
		want             parsedRepoURL
		wantErr          bool
	}{
		{
			name:   "github.com repo URL is inferred as github with no api base",
			rawURL: "https://github.com/acme/api",
			want:   parsedRepoURL{Provider: scm.ProviderGitHub, Owner: "acme", Repo: "api"},
		},
		{
			name:   "self-hosted host is inferred as gitea with an api base at the domain root",
			rawURL: "https://git.example.com/acme/api",
			want:   parsedRepoURL{Provider: scm.ProviderGitea, APIBaseURL: "https://git.example.com/api/v1", Owner: "acme", Repo: "api"},
		},
		{
			name:   "trailing slash is tolerated",
			rawURL: "https://github.com/acme/api/",
			want:   parsedRepoURL{Provider: scm.ProviderGitHub, Owner: "acme", Repo: "api"},
		},
		{
			name:             "explicit provider override wins over host inference",
			rawURL:           "https://git.company.internal/acme/api",
			providerOverride: scm.ProviderGitea,
			want:             parsedRepoURL{Provider: scm.ProviderGitea, APIBaseURL: "https://git.company.internal/api/v1", Owner: "acme", Repo: "api"},
		},
		{
			name:    "org-style single segment is rejected (not a repo URL)",
			rawURL:  "https://github.com/acme",
			wantErr: true,
		},
		{
			name:    "more than two segments are rejected",
			rawURL:  "https://git.example.com/a/b/c",
			wantErr: true,
		},
		{
			name:    "missing scheme is rejected",
			rawURL:  "github.com/acme/api",
			wantErr: true,
		},
		{
			name:    "missing path is rejected",
			rawURL:  "https://github.com",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseRepoURL(tt.rawURL, tt.providerOverride)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("got %+v, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}
