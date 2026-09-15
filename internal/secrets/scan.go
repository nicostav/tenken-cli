package secrets

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/betterleaks/betterleaks/config"
	"github.com/betterleaks/betterleaks/detect"
	"github.com/betterleaks/betterleaks/sources"
	"github.com/betterleaks/betterleaks/sources/scm"
)

// secretMaskPercent is how much of a matched secret's value gets masked
// out before it's kept on a Finding -- see Finding's doc comment on why
// this is partial rather than the full redaction betterleaks defaults to.
// 80 keeps roughly the first fifth of the value visible (e.g. "AKIA1B2C..."
// for a 20-character key): enough to confirm it's a real, specific
// credential and spot-check it against the live one, not enough to be a
// usable credential on its own.
const secretMaskPercent = 80

// ScanRepo scans dir -- an already-cloned repository (see internal/clone,
// which owns cloning; the same clone is shared with internal/pipelines'
// poutine scan against the same directory rather than cloning twice) --
// for secrets across its commit history with betterleaks. cloneURL is
// dir's origin -- not used to clone anything here, only to build a web
// link for any finding (GitHub and Gitea/Forgejo both understood -- see
// commitAndFileURLs) and to populate betterleaks' own
// sources.Git.RemoteURL. A scan failure degrades to an Unknown result
// rather than a hard error -- consistent with how the rest of this tool
// treats a check that couldn't run (see internal/github's 403 handling)
// -- so one repo's scan failing doesn't abort the whole audit. dir must
// already be a full (not shallow) clone for this scan to find secrets
// that were committed and later deleted -- see
// policy.SecretScanningPolicy.Shallow and the caller in cmd/tenken-cli
// that decides the shared clone's depth.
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
func ScanRepo(ctx context.Context, dir, cloneURL string) (*ScanResult, error) {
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
		// Partial masking, not full redaction: Finding.Match/Secret are
		// meant to carry a masked-but-recognizable value -- see Finding's
		// doc comment. Still done here (mutating betterleaks' own Finding)
		// rather than skipped, so the mask is applied exactly once, in one
		// place, before the value is copied onto anything this package
		// returns.
		f.Redact(secretMaskPercent)

		commitURL, fileURL := commitAndFileURLs(cloneURL, f.Commit, f.File, f.StartLine, f.EndLine)

		result.Findings = append(result.Findings, Finding{
			RuleID:      f.RuleID,
			Description: f.Description,
			File:        f.File,
			StartLine:   f.StartLine,
			EndLine:     f.EndLine,
			Commit:      f.Commit,
			Author:      f.Author,
			Date:        f.Date,
			Match:       f.Match,
			Secret:      f.Secret,
			CommitURL:   commitURL,
			FileURL:     fileURL,
		})
	}

	return result, nil
}

// commitAndFileURLs builds a web link for browsing straight to a finding,
// given the repo's clone URL plus the finding's commit/file/line range --
// GitHub and Gitea/Forgejo both understood, since this package is a
// collection-layer source shared by every scm.Client provider, not just
// GitHub (see CLAUDE.md's "Architecture" section). Returns empty strings
// (rather than a guessed or broken link) when cloneURL isn't a
// recognizable https://<host>/<owner>/<repo>[.git] URL, or when commit is
// empty -- neither of which should happen for a finding produced by this
// file's git-history scan, but a missing link is a much better failure
// mode here than a wrong one.
func commitAndFileURLs(cloneURL, commit, file string, startLine, endLine int) (commitURL, fileURL string) {
	host, owner, repo, ok := hostOwnerRepo(cloneURL)
	if !ok || commit == "" {
		return "", ""
	}

	base := fmt.Sprintf("https://%s/%s/%s", host, owner, repo)
	commitURL = fmt.Sprintf("%s/commit/%s", base, commit)
	if file == "" {
		return commitURL, ""
	}

	anchor := fmt.Sprintf("#L%d", startLine)
	if endLine > startLine {
		anchor = fmt.Sprintf("#L%d-L%d", startLine, endLine)
	}

	// GitHub's file-at-commit path is ".../blob/<commit>/<path>";
	// Gitea/Forgejo's is ".../src/commit/<commit>/<path>" -- same
	// github.com-vs-everything-else split used throughout this tool (see
	// cmd/tenken-cli/orgurl.go's parseOrgURL) to infer which of the two a
	// host is.
	filePrefix := "src/commit/" + commit
	if host == "github.com" {
		filePrefix = "blob/" + commit
	}
	fileURL = fmt.Sprintf("%s/%s/%s%s", base, filePrefix, escapeURLPath(file), anchor)
	return commitURL, fileURL
}

// hostOwnerRepo extracts "<host>, <owner>, <repo>" from an
// https://<host>/<owner>/<repo>[.git] clone URL. ok is false for any URL
// shape this doesn't recognize, so the caller can skip link generation
// rather than build one from a guess.
func hostOwnerRepo(cloneURL string) (host, owner, repo string, ok bool) {
	u, err := url.Parse(cloneURL)
	if err != nil || u.Host == "" {
		return "", "", "", false
	}

	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", false
	}
	return u.Host, parts[0], strings.TrimSuffix(parts[1], ".git"), true
}

// escapeURLPath percent-encodes each segment of a repo-relative file path
// for use in a commit-scoped file URL, without encoding the "/"
// separators themselves.
func escapeURLPath(file string) string {
	segments := strings.Split(file, "/")
	for i, seg := range segments {
		segments[i] = url.PathEscape(seg)
	}
	return strings.Join(segments, "/")
}
