package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/scm"
)

// TestReportJSONShape pins the report's wire format for both scan targets:
// an org scan always has an "org" section, a repo scan (TargetRepo) omits
// it entirely (omitempty -- a zero struct would wrongly read as "checked,
// nothing found") and carries the repo name plus authenticated=false for
// anonymous runs.
func TestReportJSONShape(t *testing.T) {
	base := RunMetadata{
		Timestamp:  time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC),
		Org:        "acme",
		OrgURL:     "https://github.com/acme",
		Provider:   scm.ProviderGitHub,
		PolicyFile: "policy.yml",
	}

	t.Run("org scan includes the org section", func(t *testing.T) {
		r := Report{
			RunMetadata: base,
			Org:         &OrgReport{Findings: []policy.Finding{{Check: "org.allowed_actions", Status: policy.StatusPass}}},
			Repos:       []RepoReport{{Name: "api"}},
		}
		r.RunMetadata.Target = TargetOrg
		r.RunMetadata.Authenticated = true

		var m map[string]any
		if err := json.Unmarshal(mustJSON(t, r), &m); err != nil {
			t.Fatal(err)
		}
		if _, ok := m["org"]; !ok {
			t.Error(`org scan: report is missing the "org" section`)
		}
		rm := m["run_metadata"].(map[string]any)
		if rm["target"] != "org" || rm["authenticated"] != true {
			t.Errorf("run_metadata = %v, want target=org authenticated=true", rm)
		}
		if _, ok := rm["repo"]; ok {
			t.Error(`org scan: run_metadata should omit "repo"`)
		}
	})

	t.Run("anonymous repo scan omits org and records target/auth", func(t *testing.T) {
		r := Report{
			RunMetadata: base,
			Repos:       []RepoReport{{Name: "api"}},
		}
		r.RunMetadata.Target = TargetRepo
		r.RunMetadata.Repo = "api"
		r.RunMetadata.OrgURL = "https://github.com/acme/api"
		r.RunMetadata.Authenticated = false

		var m map[string]any
		if err := json.Unmarshal(mustJSON(t, r), &m); err != nil {
			t.Fatal(err)
		}
		if _, ok := m["org"]; ok {
			t.Error(`repo scan: "org" section must be omitted, not serialized as an empty object`)
		}
		rm := m["run_metadata"].(map[string]any)
		if rm["target"] != "repo" || rm["repo"] != "api" || rm["authenticated"] != false {
			t.Errorf("run_metadata = %v, want target=repo repo=api authenticated=false", rm)
		}
	})
}

func mustJSON(t *testing.T, r Report) []byte {
	t.Helper()
	var sb strings.Builder
	if err := Write(&sb, r); err != nil {
		t.Fatal(err)
	}
	return []byte(sb.String())
}
