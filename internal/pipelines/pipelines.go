// Package pipelines analyzes an already-cloned repository's CI/CD pipeline
// definitions (GitHub Actions workflows, and whatever else poutine's rule
// set covers) for supply-chain risks, using poutine
// (github.com/boostsecurityio/poutine) as a Go library. poutine was picked
// over zizmor for the same reason betterleaks was picked over gitleaks in
// internal/secrets: it's a native Go module with an importable,
// non-internal package layout (analyze, opa, providers/local,
// providers/gitops, models), so it can run in-process the same way
// betterleaks does, rather than needing a second language runtime shelled
// out to as a subprocess.
//
// This package makes no policy decisions -- which repos to scan, which
// rule IDs to ignore for an engagement, and what to do with the findings
// are decided by internal/policy -- and does no output formatting. It
// sits alongside internal/secrets as a second clone-based collection
// source, sharing internal/clone's Workspace: see CLAUDE.md's
// "Architecture" section for the three-layer split this extends.
//
// ScanRepo takes an already-cloned directory rather than cloning itself --
// internal/clone owns cloning, and the same clone is shared with
// internal/secrets' betterleaks scan rather than cloning the repo twice.
// Only the leaf packages listed above are ever imported here, deliberately
// never github.com/boostsecurityio/poutine/cmd: that package is where
// poutine's CLI wires up things this tool has no reason to trigger --
// SCM-API-based (non-local) analysis modes that would call out to GitHub
// directly instead of using the clone already on disk, an MCP server, and
// a once-a-day update-check network call -- none of which exist as
// reachable code once cmd is left out of the import graph entirely, not
// just unused by convention. ScanRepo instead drives poutine through
// analyze.Analyzer.AnalyzeLocalRepo, the same call poutine's own
// "analyze_local" command makes, backed by providers/local (which never
// calls a remote SCM API: it just parses the clone's already-local
// "origin" remote URL for repo-name metadata) and providers/gitops'
// LocalGitClient (which reads the clone via go-git's PlainOpen -- an
// in-process, offline read of the .git directory already on disk, not a
// network call and not a git subprocess). Findings are read directly off
// AnalyzeLocalRepo's return value using poutine's own noop formatter, so
// nothing is written to stdout or disk by poutine itself; internal/report
// is the only place this tool's own output is produced.
//
// Unlike betterleaks (see internal/secrets' ScanRepo doc comment),
// poutine has no code path outside its cmd package that calls Fatal or
// os.Exit, so no equivalent crash-isolation caveat applies here.
package pipelines

// Finding is one poutine rule match against a repo's pipeline
// configuration.
type Finding struct {
	RuleID      string
	Title       string
	Description string
	// Severity is the matched rule's configured level (e.g. "error",
	// "warning", "note"), as poutine's own rule set defines it.
	Severity string

	// Path, Line, Job, and Step locate the match within the repo -- Job
	// and Step are empty when a finding isn't scoped to a specific
	// workflow job/step (e.g. a repo-wide finding).
	Path string
	Line int
	Job  string
	Step string

	Detail string
}

// ScanResult is the outcome of scanning one repository's pipeline
// configuration. Unknown is true when the scan itself could not complete
// -- clone/open failure, analysis error -- which must never be reported
// the same way as a clean scan that genuinely found nothing. This mirrors
// the rule CLAUDE.md's "Auth" section applies to a 403 from insufficient
// token scope, and internal/secrets.ScanResult's same rule: "couldn't
// verify" and "verified clean" must never collapse into the same reported
// value.
type ScanResult struct {
	Findings      []Finding
	Unknown       bool
	UnknownReason string
}
