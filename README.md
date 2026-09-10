# tenken-cli

A CLI tool for auditing GitHub organization and repository settings
relevant to CI/CD security reviews: branch protection, Actions
permissions, workflow token permissions, environment protection rules,
security features (secret scanning, code scanning, Dependabot), runner
config, and more. It can also clone repos locally and scan their commit
history for leaked credentials (see "Secret scanning" below). Findings
are evaluated against a per-engagement YAML policy file, so thresholds
can change per customer without a rebuild.

## Usage

Run with no arguments for an interactive menu (org, policy file, GitHub
token):

```
tenken-cli
```

Or pass flags directly:

```
tenken-cli --org my-org --policy policy.yaml
```

You'll be prompted for a GitHub personal access token (masked input).
`GITHUB_TOKEN` can be set instead of the prompt.

A colored summary prints to the terminal. At the end you're asked whether
to save the full JSON report, written to the working directory as
`tenken-<org>-<timestamp>.json`.

### Required PAT permissions

Use a fine-grained PAT scoped to the organization being audited, with:

| Scope | Permission | Access | Used for |
|---|---|---|---|
| Repository | Administration | Read | Branch protection, default workflow permissions |
| Repository | Contents | Read | Branch listing, CODEOWNERS check |
| Repository | Metadata | Read | Repo listing (included automatically on every fine-grained PAT) |
| Repository | Actions | Read | Environment listing |
| Repository | Secrets | Read | Secret name checks |
| Repository | Variables | Read | Variable name checks |
| Organization | Administration | Read | Org Actions permissions, org settings (default repo permission, 2FA requirement) |
| Organization | Members | Read | Outside collaborator count |
| Organization | Self-hosted runners | Read | Runner ephemeral check |

A missing permission surfaces as `unknown` on the affected checks rather
than a silent pass or failure.

## Policy configuration

Copy `policy.example.yaml` per engagement and edit the thresholds:

```
cp policy.example.yaml customer-a.yaml
tenken-cli --org customer-a --policy customer-a.yaml
```

Each key is commented with which checklist item it maps to and whether
it's implemented.

## Secret scanning

Set `secret_scanning.mode` to `all` or `marked` in your policy file to
clone repos locally and scan their full commit history for leaked
credentials, using [betterleaks](https://github.com/betterleaks/betterleaks)
(the actively developed successor to gitleaks, which its maintainer has
declared feature-complete). This is opt-in and off by default (`mode:
none`) since it's a lot more expensive than the API-only checks elsewhere
in this tool.

Requires `git` on PATH -- checked at startup, before anything else runs,
if secret scanning is enabled. Each repo is cloned into a temporary,
owner-only-permission directory outside the project tree (not the working
directory, not `$HOME`) and removed as soon as its scan finishes; nothing
is left on disk after the run, including on a Ctrl-C mid-scan. No extra
PAT scope is needed beyond `Repository: Contents: Read`, already required
above.

See `policy.example.yaml`'s `secret_scanning` block for the full set of
options (`mode`, `include_repos`, `shallow`, `ignore_rules`,
`timeout_seconds`). The interactive menu (no flags) can override the
policy file's values for a single run, including which repos to scan
(picked from the org's actual repo list) and whether to exclude
betterleaks' `generic-password` rule -- a broad hardcoded-password-literal
match with no narrower replacement in betterleaks' ruleset, and by far the
noisiest rule in the default set.

## Building locally

Everything runs in Docker — no local Go toolchain needed.

```
make build          # compile ./bin/tenken-cli
make run ARGS="--org my-org --policy policy.yaml"
make test           # go test ./...
make lint           # golangci-lint
make fmt            # gofmt
make debug          # headless Delve on :2345
make licenses       # regenerate THIRD_PARTY_LICENSES.md
```

Run `make help` for the full list.

## Continuous integration

Every push and pull request runs `.woodpecker/ci.yml` (fmt, lint, test)
on the project's self-hosted Woodpecker instance. Tagging a release
(`vX.Y.Z`) runs `.woodpecker/release.yml`, which builds cross-platform
binaries with `goreleaser` and publishes them to a release on
`git.disroot.org`.

## License

MIT — see [LICENSE](LICENSE). Third-party dependency licenses are listed
in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) (regenerate with
`make licenses`); all permissive except two MPL-2.0 packages imported
unmodified, no GPL/LGPL/AGPL anywhere in the dependency tree.
