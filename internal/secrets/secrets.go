// Package secrets clones GitHub repositories into a local temporary
// workspace and scans their full commit history for leaked credentials,
// using betterleaks (github.com/betterleaks/betterleaks) as a Go library.
// gitleaks, betterleaks' predecessor, was declared feature-complete by its
// maintainer with future releases limited to security patches; active
// detection-rule development moved to betterleaks, built by the same team.
//
// This package makes no policy decisions -- which repos to scan, and what
// to do with the findings, are decided by internal/policy -- and does no
// output formatting. It sits alongside internal/github as a second
// collection-layer source feeding the same policy/report layers: see
// CLAUDE.md's "Architecture" section for the three-layer split this
// extends.
//
// The scratch-directory clone mechanics (Workspace, CloneRepo,
// CheckGitAvailable) live in internal/clone rather than here, since
// internal/pipelines (poutine) needs the exact same "clone a repo,
// remove it when every reader is done" behavior and the two packages
// share one clone per repo -- see internal/clone's package doc comment.
package secrets

// Finding is one secret-scanning match from a repo's commit history.
//
// Match and Secret carry the matched key/value text, but only in
// partially-masked form (see secretMaskPercent in scan.go): CLAUDE.md's
// "Auth" section rule of "secrets: names only, never values" is about the
// GitHub-API-level secrets/variables inventory in internal/github, a
// different kind of check (that one has no legitimate reason to ever see
// the value). Here the entire point of the check is to surface a leaked
// credential, so showing enough of it to confirm it's real and identify
// which key it is -- without emitting the full, live, usable value into a
// report file -- is the deliberate tradeoff. Never populate these fields
// with an unmasked value.
type Finding struct {
	RuleID      string
	Description string
	File        string
	StartLine   int
	EndLine     int
	Commit      string
	Author      string
	Date        string

	// Match and Secret are partially masked -- see the type doc above.
	// Match is the full matched text (often a "key = value"-shaped
	// snippet); Secret is just the captured credential value.
	Match  string
	Secret string

	// CommitURL and FileURL are web links for browsing straight to this
	// finding -- the commit, and the file at that commit with the
	// matched lines anchored. Both GitHub and Gitea/Forgejo clone URLs
	// are understood -- see commitAndFileURLs in scan.go. Empty when the
	// clone URL isn't a recognizable https://<host>/<owner>/<repo> URL,
	// since a link can't be built in that case.
	CommitURL string
	FileURL   string
}

// ScanResult is the outcome of scanning one repository's commit history.
// Unknown is true when the scan itself could not complete -- clone
// failure, git error, timeout -- which must never be reported the same
// way as a clean scan that genuinely found nothing. This mirrors the rule
// CLAUDE.md's "Auth" section applies to a 403 from insufficient token
// scope: "couldn't verify" and "verified clean" must never collapse into
// the same reported value.
type ScanResult struct {
	Findings      []Finding
	Unknown       bool
	UnknownReason string
}
