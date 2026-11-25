# tenken-cli

tenken-cli audits GitHub, Gitea, and Forgejo organization and repository
settings for CI/CD security reviews — branch protection, Actions and workflow
token permissions, deployment environments, secret inventories, and more —
against a per-engagement YAML policy file. Every check reports an explicit
outcome, so "couldn't verify" never reads as "compliant".

![Interactive demo](assets/demo.gif)

## Install

Download a binary from the [releases page](https://git.disroot.org/nicostav/tenken-cli/releases)
(Linux, macOS, Windows × amd64/arm64), or build from source:

```console
git clone https://git.disroot.org/nicostav/tenken-cli.git
cd tenken-cli
make build   # compiles ./bin/tenken-cli inside Docker — no local Go toolchain needed
```

## Usage

Run with no arguments for the interactive menu shown above, or pass flags
directly:

```console
cp example-policy.yml my-org.yaml   # per-engagement policy, then edit thresholds
tenken-cli --org-url https://github.com/my-org --policy my-org.yaml
```

Unless `--anonymous` is passed, you're prompted for a personal access token
(masked input; `GITHUB_TOKEN`/`GITEA_TOKEN` work as non-interactive fallbacks) —
see [Providers, tokens & anonymous scanning](docs/providers.md) for the
required token scopes. A single public repository can be audited without any
token at all:

```console
tenken-cli --repo-url https://github.com/my-org/my-repo --policy my-org.yaml --anonymous
```

At the end of a run you're asked whether to save the full JSON report, written
to the working directory as `tenken-<org>-<timestamp>.json`.

## Reading the results

Each check reports one of four outcomes: `pass`, `fail`, `unknown` (couldn't
verify — e.g. missing token scope), or `not_applicable` (the provider has no
such setting). `unknown` and `not_applicable` are never collapsed into a pass
or a fail. See [Output & report format](docs/output.md).

## Documentation

- [Policy configuration](docs/policy.md) — all thresholds live in the YAML policy file, never in code
- [Providers, tokens & anonymous scanning](docs/providers.md) — GitHub vs Gitea/Forgejo, PAT scopes, tokenless public-repo scans
- [Clone-based scanning](docs/scanning.md) — secret scanning and pipeline scanning of repo contents
- [Output & report format](docs/output.md) — terminal summary and JSON report
- [Development](docs/development.md) — build, test, lint, release; regenerating the demo GIF

## License

MIT — see [LICENSE](LICENSE). Third-party dependency licenses are listed in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
