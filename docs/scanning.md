# Clone-based scanning

Two checks work by cloning a repo locally instead of calling the platform
API, and are opt-in per engagement because cloning every repo in an org is
far more expensive than the API-only checks:

| | Scans for | Engine | Policy key |
|---|---|---|---|
| **Secret scanning** | Leaked credentials, across full commit history | [betterleaks](https://github.com/betterleaks/betterleaks) | `secret_scanning` |
| **Pipeline scanning** | CI/CD supply-chain risks in workflow definitions | [poutine](https://github.com/boostsecurityio/poutine) | `pipeline_scanning` |

(betterleaks is the actively developed successor to gitleaks, which its
maintainer has declared feature-complete with security patches only.)

Both are configured the same way in your policy YAML: a `mode` of `all`
(every repo in scope), `marked` (only `include_repos`), or `none` (the
default — scans nothing), plus an `ignore_rules` list for known false
positives and a `timeout_seconds` override. See `example-policy.yml`'s
`secret_scanning` and `pipeline_scanning` blocks for the full set of
options. Running interactively lets you override the policy file's
values for a single run — including picking which repos to scan from the
org's actual repo list, and, for secret scanning, a dedicated toggle for
betterleaks' `generic-password` rule, a broad and noisy match with no
narrower replacement in its ruleset.

If a repo is in scope for both scans, only one clone is made and it's
shared between them — poutine only ever looks at the clone's current
state, so `secret_scanning.shallow` decides the shared clone's depth (full
history vs. tip-of-default-branch-only).

Either scan being enabled requires `git` on PATH, checked once at startup
before anything else runs. Each repo is cloned into a temporary,
owner-only-permission directory outside the project tree (not the working
directory, not `$HOME`) and removed as soon as every scan reading it has
finished; nothing is left on disk after the run, including on a Ctrl-C
mid-scan, and a directory orphaned by a crashed prior run is swept up at
the start of the next one. Cloning also ignores any ambient git credential
helper configured on the host, so a clone never authenticates as anything
other than the PAT you supplied at the prompt.
