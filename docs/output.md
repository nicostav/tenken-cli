# Output & report format

Every run prints a terminal summary (colored when stderr is a terminal and
`NO_COLOR` is unset) and can write a JSON report to the working directory as
`tenken-<org>-<timestamp>.json`.

The JSON report contains run metadata (timestamp, target — `org` or `repo` —,
org/owner, repo name for repo scans, target URL, provider, policy file used,
whether the run was authenticated), org-level settings and findings (org
scans only; omitted for repo scans), and a per-repo array with both raw
collected values and evaluated findings.

Any field that couldn't be verified due to insufficient token scope is
represented explicitly as `"unknown"` rather than omitted or defaulted to
a boolean — see [Required PAT permissions](providers.md#required-pat-permissions).
A check the provider being audited has no equivalent setting for at all
(see [Providers](providers.md#providers)) is `"not_applicable"` instead — a
third, distinct outcome, never collapsed into `"unknown"` or a real
pass/fail.

Secret- and pipeline-scanning findings, when either scan is enabled, are
grouped by repo and file in the terminal summary; secret-scan matches
additionally link back to the offending commit and file (pipeline-scan
findings are about current config, not a specific commit, so they carry a
severity badge and job/step location instead).
