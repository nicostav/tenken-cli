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

// Target identifies what a run audited: an organization/owner (TargetOrg,
// the default) or a single repository (TargetRepo, via --repo-url).
type Target string

const (
	TargetOrg  Target = "org"
	TargetRepo Target = "repo"
)

// Report is the full JSON output for one audit run.
type Report struct {
	RunMetadata RunMetadata `json:"run_metadata"`

	// Org is nil for a single-repo scan (TargetRepo) -- there is no org
	// to check -- hence a pointer with omitempty rather than a zero-valued
	// struct that would serialize as an empty object and read as "checked,
	// nothing found".
	Org   *OrgReport   `json:"org,omitempty"`
	Repos []RepoReport `json:"repos"`
}

// RunMetadata records what produced this report.
type RunMetadata struct {
	Timestamp time.Time `json:"timestamp"`

	// Target is what this run audited: TargetOrg or TargetRepo.
	Target Target `json:"target"`

	// Org is the organization/owner name parsed out of the target URL this
	// run was given, e.g. "acme" from "https://git.example.com/acme" (org
	// scan) or "https://github.com/acme/api" (repo scan).
	Org string `json:"org"`

	// Repo is the repository name for a TargetRepo run, e.g. "api" from
	// "https://github.com/acme/api". Empty for org scans.
	Repo string `json:"repo,omitempty"`

	// OrgURL is the full target URL value this run was given, unparsed
	// (--org-url or --repo-url).
	OrgURL string `json:"org_url"`

	// Authenticated is false for an anonymous (no-token) run, e.g. a
	// public-repo scan via --anonymous: checks that require authentication
	// are reported as unknown in that mode -- see scm.Anonymous.
	Authenticated bool `json:"authenticated"`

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
