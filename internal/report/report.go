// Package report takes collected data and policy findings and writes JSON.
// It makes no API calls and applies no policy logic -- see CLAUDE.md's
// "Architecture" section.
package report

import (
	"encoding/json"
	"io"
	"time"

	"git.disroot.org/nicostav/tenken-cli/internal/github"
	"git.disroot.org/nicostav/tenken-cli/internal/pipelines"
	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/secrets"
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

	// SecretScanning is the secret-scanning config actually used for this
	// run. The interactive menu can override PolicyFile's on-disk
	// secret_scanning values for a single run (see cmd/tenken-cli's
	// runMenu) -- recording the effective values here, rather than just
	// pointing at PolicyFile, keeps the report accurate even when they
	// diverge.
	SecretScanning policy.SecretScanningPolicy `json:"secret_scanning"`

	// PipelineScanning is the pipeline-scanning config actually used for
	// this run -- same reasoning as SecretScanning above.
	PipelineScanning policy.PipelineScanningPolicy `json:"pipeline_scanning"`
}

// OrgReport holds org-level collected data and findings.
type OrgReport struct {
	ActionsPermissions   *github.OrgActionsPermissions `json:"actions_permissions"`
	Settings             *github.OrgSettings           `json:"settings"`
	OutsideCollaborators *github.OutsideCollaborators  `json:"outside_collaborators"`
	Runners              *github.RunnerList            `json:"runners"`
	Findings             []policy.Finding              `json:"findings"`
}

// RepoReport holds one repository's collected data and findings.
type RepoReport struct {
	Name                string                      `json:"name"`
	Settings            github.Repo                 `json:"settings"`
	BranchProtection    []github.BranchProtection   `json:"branch_protection"`
	Codeowners          *github.CodeownersCheck     `json:"codeowners"`
	WorkflowPermissions *github.WorkflowPermissions `json:"workflow_permissions"`
	Environments        *github.EnvironmentList     `json:"environments"`
	SecretNames         *github.SecretNames         `json:"secret_names"`
	// SecretScan is nil for a repo out of scope for secret scanning (see
	// policy.ShouldScanRepo), not just empty -- distinguishing "not
	// scanned" from "scanned, nothing found".
	SecretScan *secrets.ScanResult `json:"secret_scan,omitempty"`

	// PipelineScan is nil for a repo out of scope for pipeline scanning
	// (see policy.ShouldScanRepoForPipelines) -- same "not scanned" vs.
	// "scanned, nothing found" distinction as SecretScan above.
	PipelineScan *pipelines.ScanResult `json:"pipeline_scan,omitempty"`
	Findings     []policy.Finding      `json:"findings"`
}

// Write encodes r as indented JSON to w.
func Write(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
