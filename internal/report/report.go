// Package report takes collected data and policy findings and writes JSON.
// It makes no API calls and applies no policy logic -- see CLAUDE.md's
// "Architecture" section.
package report

import (
	"encoding/json"
	"io"
	"time"

	"git.disroot.org/nicostav/tenken-cli/internal/pipelines"
	"git.disroot.org/nicostav/tenken-cli/internal/policy"
	"git.disroot.org/nicostav/tenken-cli/internal/scm"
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
	Timestamp time.Time `json:"timestamp"`

	// Org is the organization/owner name parsed out of the --org-url this
	// run was given, e.g. "acme" from "https://git.example.com/acme".
	Org string `json:"org"`

	// OrgURL is the full --org-url value this run was given, unparsed.
	OrgURL string `json:"org_url"`

	// Provider is which source-control platform OrgURL resolved to
	// (scm.ProviderGitHub or scm.ProviderGitea), whether inferred from
	// OrgURL's host or set explicitly via --provider.
	Provider   scm.Provider `json:"provider"`
	PolicyFile string       `json:"policy_file"`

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
	ActionsPermissions   *scm.OrgActionsPermissions `json:"actions_permissions"`
	Settings             *scm.OrgSettings           `json:"settings"`
	OutsideCollaborators *scm.OutsideCollaborators  `json:"outside_collaborators"`
	Runners              *scm.RunnerList            `json:"runners"`
	Findings             []policy.Finding           `json:"findings"`
}

// RepoReport holds one repository's collected data and findings.
type RepoReport struct {
	Name                string                   `json:"name"`
	Settings            scm.Repo                 `json:"settings"`
	BranchProtection    []scm.BranchProtection   `json:"branch_protection"`
	Codeowners          *scm.CodeownersCheck     `json:"codeowners"`
	WorkflowPermissions *scm.WorkflowPermissions `json:"workflow_permissions"`
	Environments        *scm.EnvironmentList     `json:"environments"`
	SecretNames         *scm.SecretNames         `json:"secret_names"`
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
