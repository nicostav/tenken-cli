// Package report takes collected data and policy findings and writes JSON.
// It makes no API calls and applies no policy logic -- see CLAUDE.md's
// "Architecture" section.
package report

import (
	"encoding/json"
	"io"
	"time"

	"git.disroot.org/nicostav/tenken-cli/internal/github"
	"git.disroot.org/nicostav/tenken-cli/internal/policy"
)

// Report is the full JSON output for one audit run.
type Report struct {
	RunMetadata RunMetadata  `json:"run_metadata"`
	Org         OrgReport    `json:"org"`
	Repos       []RepoReport `json:"repos"`
}

// RunMetadata records what produced this report.
type RunMetadata struct {
	Timestamp  time.Time `json:"timestamp"`
	Org        string    `json:"org"`
	PolicyFile string    `json:"policy_file"`
}

// OrgReport holds org-level collected data and findings.
type OrgReport struct {
	ActionsPermissions *github.OrgActionsPermissions `json:"actions_permissions"`
	Findings           []policy.Finding              `json:"findings"`
}

// RepoReport holds one repository's collected data and findings.
type RepoReport struct {
	Name             string                    `json:"name"`
	BranchProtection []github.BranchProtection `json:"branch_protection"`
	Findings         []policy.Finding          `json:"findings"`
}

// Write encodes r as indented JSON to w.
func Write(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
