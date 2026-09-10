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
package secrets

// Finding is one secret-scanning match from a repo's commit history.
// Deliberately carries no field that could hold the matched secret value,
// even redacted -- see CLAUDE.md's "Auth" section ("secrets: names only,
// never values"), extended here to scan results.
type Finding struct {
	RuleID      string
	Description string
	File        string
	StartLine   int
	EndLine     int
	Commit      string
	Author      string
	Date        string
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
