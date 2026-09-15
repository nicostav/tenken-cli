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
			name:   "self-hosted instance under a base path keeps that path in the api base",
			rawURL: "https://tools.example.com/git/acme",
			want:   parsedOrgURL{Provider: scm.ProviderGitea, OrgName: "acme", APIBaseURL: "https://tools.example.com/git/api/v1"},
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
