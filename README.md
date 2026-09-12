# tenken-cli

A CLI for auditing GitHub org/repo settings for CI/CD security reviews,
evaluated against a per-engagement YAML policy file.


## Preview

```
tenken-cli audit: sample-org
policy: sample-policy.yaml
run at: 2026-09-12T14:32:07Z

Outside collaborators: 3

Findings:
  [PASS]    org.allowed_actions
  [PASS]    org.default_repository_permission
  [FAIL]    org.require_two_factor_authentication
            2FA is not enforced for organization members

repo: sample-payments-api
  [PASS]    branch_protection.require_pull_request (main)
  [FAIL]    branch_protection.required_approving_review_count (main)
            1 required reviewer(s), policy requires 2
  [UNKNOWN] branch_protection.require_signed_commits (main)
            403 from GitHub -- token missing Repository: Administration: Read
  [PASS]    repo.require_codeowners_file
  [FAIL]    workflows.default_permissions
            default GITHUB_TOKEN permission is "write", policy requires "read"
  [PASS]    security_features.require_dependabot_security_updates
  [FAIL]    secret_scanning.finding -- 2 finding(s):
      config/database.yml
        - [generic-password] Hardcoded password in assignment
          match: pass********23
          commit: 8f3a1c9d2e4b by jdoe on 2025-11-03
            link: https://github.com/sample-org/sample-payments-api/commit/8f3a1c9d2e4b1a2b3c4d5e6f7890abcdef12345
            file: https://github.com/sample-org/sample-payments-api/blob/8f3a1c9d2e4b1a2b3c4d5e6f7890abcdef12345/config/database.yml
      scripts/deploy.sh
        - [aws-access-key-id] AWS Access Key ID
          match: AKIA****************MPLE
          commit: 1a2b3c4d5e6f by build-bot on 2025-12-15
            link: https://github.com/sample-org/sample-payments-api/commit/1a2b3c4d5e6f7890abcdef1234567890abcdef12
  [FAIL]    pipeline_scanning.finding -- 1 finding(s):
      .github/workflows/deploy.yml
        - [unpinned-action] [WARNING] Action referenced by tag, not a commit SHA
          third-party action "aws-actions/configure-aws-credentials@v2" should be pinned to a full commit SHA
          in: deploy / configure-aws-credentials
```


## Contents

- [Usage](#usage)
- [Required PAT permissions](#required-pat-permissions)
- [Policy configuration](#policy-configuration)
- [Clone-based scanning](#clone-based-scanning)
- [Output](#output)
- [Building locally](#building-locally)
- [License](#license)


## Usage

Run with no arguments for an interactive menu — pick the org, the policy
file, and (if enabled in the policy) which repos to run clone-based scans
against, all from live data instead of typing things from memory:

```
tenken-cli
```

Or skip the menu and pass flags directly:

```
tenken-cli --org my-org --policy policy.yaml
```

Either way you're prompted for a GitHub personal access token (masked
input; `GITHUB_TOKEN` works as a non-interactive fallback). If the token
has no expiration set, you get a warning — not a hard stop, since
expiration is a property of the token itself and can't be enforced by the
tool.

At the end of a run you're asked whether to save the full JSON report,
written to the working directory as `tenken-<org>-<timestamp>.json`.


## Required PAT permissions

Use a fine-grained PAT scoped to the organization being audited, with:

| Scope | Permission | Access | Used for |
|---|---|---|---|
| Repository | Administration | Read | Branch protection, default workflow permissions |
| Repository | Contents | Read | Branch listing, CODEOWNERS check, clone-based scanning |
| Repository | Metadata | Read | Repo listing (included automatically on every fine-grained PAT) |
| Repository | Actions | Read | Environment listing |
| Repository | Secrets | Read | Secret name checks |
| Repository | Variables | Read | Variable name checks |
| Organization | Administration | Read | Org Actions permissions, org settings (default repo permission, 2FA requirement) |
| Organization | Members | Read | Outside collaborator count |
| Organization | Self-hosted runners | Read | Runner ephemeral check |

A missing permission surfaces as `unknown` on the affected checks rather
than a silent pass or failure. Clone-based scanning (secret scanning,
pipeline scanning) needs no scope beyond `Repository: Contents: Read`
already listed above.


## Policy configuration

Copy `example-policy.yml` per engagement and edit the thresholds:

```
cp example-policy.yml customer-a.yaml
tenken-cli --org customer-a --policy customer-a.yaml
```

Policy thresholds always live in this YAML file, never hardcoded in Go —
that's what lets the same binary serve every customer engagement.


## Clone-based scanning

Two checks work by cloning a repo locally instead of calling the GitHub
API, and are opt-in per engagement because cloning every repo in an org is
far more expensive than the API-only checks above:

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


## Output

Every run produces a JSON report containing run metadata (timestamp, org,
policy file used), org-level settings and findings, and a per-repo array
with both raw collected values and evaluated findings. Any field that
couldn't be verified due to insufficient token scope is represented
explicitly as `"unknown"` rather than omitted or defaulted to a boolean —
see [Required PAT permissions](#required-pat-permissions). Secret- and
pipeline-scanning findings, when either scan is enabled, are grouped by
repo and file in the terminal summary; secret-scan matches additionally
link back to the offending commit and file (pipeline-scan findings are
about current config, not a specific commit, so they carry a severity
badge and job/step location instead).


## Building locally

Everything runs in Docker — no local Go toolchain, and no build artifacts
left on the host beyond a binary you explicitly ask for:

```
make build          # compile ./bin/tenken-cli
make run ARGS="--org my-org --policy policy.yaml"
make test           # go test ./...
make lint           # golangci-lint
make fmt            # gofmt
make tidy           # go mod tidy
make debug          # headless Delve on :2345
make licenses       # regenerate THIRD_PARTY_LICENSES.md
make clean          # remove ./bin/tenken-cli from the host
make clean-volumes  # delete the Docker-side Go build/module caches
make clean-image    # remove the local dev/debug image
```

Run `make help` for the full list with descriptions.


## License

MIT — see [LICENSE](LICENSE). Third-party dependency licenses are listed
in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) (regenerate with
`make licenses`); all permissive except two MPL-2.0 packages imported
unmodified, no GPL/LGPL/AGPL anywhere in the dependency tree.
