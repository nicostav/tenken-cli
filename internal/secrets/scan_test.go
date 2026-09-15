package secrets

import "testing"

func TestCommitAndFileURLs(t *testing.T) {
	tests := []struct {
		name          string
		cloneURL      string
		commit        string
		file          string
		startLine     int
		endLine       int
		wantCommitURL string
		wantFileURL   string
	}{
		{
			name:          "github.com URL with .git suffix, single line",
			cloneURL:      "https://github.com/acme/api.git",
			commit:        "abc123",
			file:          "config/deploy.sh",
			startLine:     12,
			endLine:       12,
			wantCommitURL: "https://github.com/acme/api/commit/abc123",
			wantFileURL:   "https://github.com/acme/api/blob/abc123/config/deploy.sh#L12",
		},
		{
			name:          "multi-line match gets a line range anchor",
			cloneURL:      "https://github.com/acme/api.git",
			commit:        "abc123",
			file:          "config/deploy.sh",
			startLine:     12,
			endLine:       14,
			wantCommitURL: "https://github.com/acme/api/commit/abc123",
			wantFileURL:   "https://github.com/acme/api/blob/abc123/config/deploy.sh#L12-L14",
		},
		{
			name:          "path segments needing escaping",
			cloneURL:      "https://github.com/acme/api.git",
			commit:        "abc123",
			file:          "some dir/a file.go",
			startLine:     1,
			endLine:       1,
			wantCommitURL: "https://github.com/acme/api/commit/abc123",
			wantFileURL:   "https://github.com/acme/api/blob/abc123/some%20dir/a%20file.go#L1",
		},
		{
			name:          "gitea/forgejo host uses the src/commit file path, not blob",
			cloneURL:      "https://git.example.com/acme/api.git",
			commit:        "abc123",
			file:          "config/deploy.sh",
			startLine:     12,
			endLine:       12,
			wantCommitURL: "https://git.example.com/acme/api/commit/abc123",
			wantFileURL:   "https://git.example.com/acme/api/src/commit/abc123/config/deploy.sh#L12",
		},
		{
			name:          "unrecognizable clone URL shape produces no links",
			cloneURL:      "https://git.example.com/acme/nested/api.git",
			commit:        "abc123",
			file:          "config/deploy.sh",
			startLine:     1,
			endLine:       1,
			wantCommitURL: "",
			wantFileURL:   "",
		},
		{
			name:          "missing commit produces no links",
			cloneURL:      "https://github.com/acme/api.git",
			commit:        "",
			file:          "config/deploy.sh",
			startLine:     1,
			endLine:       1,
			wantCommitURL: "",
			wantFileURL:   "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotCommitURL, gotFileURL := commitAndFileURLs(tt.cloneURL, tt.commit, tt.file, tt.startLine, tt.endLine)
			if gotCommitURL != tt.wantCommitURL {
				t.Errorf("commitURL = %q, want %q", gotCommitURL, tt.wantCommitURL)
			}
			if gotFileURL != tt.wantFileURL {
				t.Errorf("fileURL = %q, want %q", gotFileURL, tt.wantFileURL)
			}
		})
	}
}
