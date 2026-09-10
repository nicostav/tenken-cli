package secrets

import (
	"context"
	"fmt"

	"github.com/betterleaks/betterleaks/config"
	"github.com/betterleaks/betterleaks/detect"
	"github.com/betterleaks/betterleaks/sources"
	"github.com/betterleaks/betterleaks/sources/scm"
)

// ScanRepo clones cloneURL into ws and scans its commit history for
// secrets with betterleaks, then removes the clone (see
// Workspace.RemoveClone) so peak disk usage doesn't grow with every repo
// scanned in the run. A clone or scan failure degrades to an Unknown
// result rather than a hard error -- consistent with how the rest of this
// tool treats a check that couldn't run (see internal/github's 403
// handling) -- so one repo's scan failing doesn't abort the whole audit.
//
// KNOWN LIMITATION: betterleaks' detector construction path calls
// zerolog's Fatal(), which exits the process, on certain internal
// config-compilation failures rather than returning a Go error (see
// detect.NewDetectorContext in the betterleaks source). This should not
// trigger in practice since ScanRepo always uses betterleaks' own
// built-in default ruleset (config.Default()) rather than a
// customer-supplied one, but it means a secret scan is not as
// crash-isolated from the rest of the audit run as every other check in
// this tool -- worth revisiting if betterleaks ever exposes a
// non-fatal path for this.
func ScanRepo(ctx context.Context, ws *Workspace, repoName, cloneURL, token string, shallow bool) (*ScanResult, error) {
	dir := ws.CloneDir(repoName)
	defer func() { _ = ws.RemoveClone(repoName) }()

	if err := CloneRepo(ctx, ws, cloneURL, token, dir, shallow); err != nil {
		return &ScanResult{Unknown: true, UnknownReason: fmt.Sprintf("clone failed: %s", err)}, nil
	}

	cfg, err := config.Default()
	if err != nil {
		return nil, fmt.Errorf("load default betterleaks ruleset: %w", err)
	}

	detector := detect.NewDetectorContext(ctx, cfg, detect.ValidationOptions{})

	gitCmd, err := sources.NewGitLogCmdContext(ctx, dir, "--all")
	if err != nil {
		return &ScanResult{Unknown: true, UnknownReason: fmt.Sprintf("could not start git log: %s", err)}, nil
	}

	src := &sources.Git{
		Cmd:             gitCmd,
		ShouldSkip:      detector.SkipFunc(),
		Platform:        scm.GitHubPlatform,
		RemoteURL:       cloneURL,
		Sema:            detector.Sema,
		MaxArchiveDepth: detector.MaxArchiveDepth,
	}

	result := &ScanResult{}
	for r := range detector.Run(ctx, src) {
		if r.Err != nil {
			return &ScanResult{Unknown: true, UnknownReason: fmt.Sprintf("scan error: %s", r.Err)}, nil
		}

		f := r.Finding
		// Defense in depth: none of the fields copied below carry the
		// secret value, but redacting here keeps that true even if a
		// field is added to Finding later without updating this call site.
		f.Redact(100)

		result.Findings = append(result.Findings, Finding{
			RuleID:      f.RuleID,
			Description: f.Description,
			File:        f.File,
			StartLine:   f.StartLine,
			EndLine:     f.EndLine,
			Commit:      f.Commit,
			Author:      f.Author,
			Date:        f.Date,
		})
	}

	return result, nil
}
